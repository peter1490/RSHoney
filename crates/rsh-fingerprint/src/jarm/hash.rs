//! Offline JARM: per-probe answer extraction and the fuzzy hash, faithful to `jarm.py` v1.0.
//!
//! The reference parses each answer with fixed offsets and a few heuristics, and catches
//! Python exceptions to produce `|||` (whole answer unusable) or `|` (no extension info). This
//! module reproduces that behaviour exactly, including its quirks, so that hashes computed
//! here match hashes computed by the reference on the same bytes. Where the reference itself
//! would crash (an exception outside a `try`), the outcome is documented on each function.

use serde::{Deserialize, Serialize};

use crate::hashing::sha256_hex;

/// Raw JARM string when every probe timed out (the reference's sentinel).
pub const EMPTY_RAW: &str = "|||,|||,|||,|||,|||,|||,|||,|||,|||,|||";

/// Cipher order used by the fuzzy hash (`cipher_bytes` in the reference). It is not numeric
/// order: the TLS 1.3 suites come last.
const HASH_CIPHER_ORDER: [&str; 69] = [
    "0004", "0005", "0007", "000a", "0016", "002f", "0033", "0035", "0039", "003c", "003d", "0041",
    "0045", "0067", "006b", "0084", "0088", "009a", "009c", "009d", "009e", "009f", "00ba", "00be",
    "00c0", "00c4", "c007", "c008", "c009", "c00a", "c011", "c012", "c013", "c014", "c023", "c024",
    "c027", "c028", "c02b", "c02c", "c02f", "c030", "c060", "c061", "c072", "c073", "c076", "c077",
    "c09c", "c09d", "c09e", "c09f", "c0a0", "c0a1", "c0a2", "c0a3", "c0ac", "c0ad", "c0ae", "c0af",
    "cc13", "cc14", "cca8", "cca9", "1301", "1302", "1303", "1304", "1305",
];

/// What one probe produced.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum JarmAnswer {
    /// Bytes received (at most 1484 in the reference; may be empty on EOF).
    Data {
        /// The received bytes.
        bytes: Vec<u8>,
    },
    /// The probe timed out. In the reference this blanks the whole fingerprint.
    Timeout,
    /// Connection or send failure (refused, reset…).
    Failed,
}

/// A computed JARM.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jarm {
    /// The ten per-probe answers joined by `,` (the reference's verbose output).
    pub raw: String,
    /// The 62-character fuzzy hash.
    pub hash: String,
}

/// Python-style accessor over the received bytes.
struct Py<'a>(&'a [u8]);

/// Python exceptions that matter for the reference's control flow.
#[derive(Debug)]
enum PyErr {
    /// `IndexError` (caught by `extract_extension_info`).
    Index,
    /// Any other exception (caught only by `read_packet`).
    Other,
}

impl Py<'_> {
    fn at(&self, i: usize) -> Result<u8, PyErr> {
        self.0.get(i).copied().ok_or(PyErr::Index)
    }

    fn slice(&self, a: usize, b: usize) -> &[u8] {
        let len = self.0.len();
        let a = a.min(len);
        let b = b.min(len);
        if a >= b {
            &[]
        } else {
            self.0.get(a..b).unwrap_or(&[])
        }
    }
}

/// `int(codecs.encode(slice, 'hex'), 16)`: `ValueError` on an empty slice.
fn py_int_hex(bytes: &[u8]) -> Result<usize, PyErr> {
    if bytes.is_empty() {
        return Err(PyErr::Other);
    }
    let mut v: usize = 0;
    for b in bytes {
        v = v.checked_mul(256).ok_or(PyErr::Other)?;
        v = v.checked_add(usize::from(*b)).ok_or(PyErr::Other)?;
    }
    Ok(v)
}

/// Extension value as collected by the reference: `""` (a `str`) for zero-length bodies.
enum ExtValue<'a> {
    EmptyStr,
    Bytes(&'a [u8]),
}

/// Port of the reference `extract_extension_info`. Arithmetic is plain `usize` on purpose:
/// every operand is a constant, one input byte (`counter` ≤ 255) or a 16-bit length read from
/// the answer (≤ 65535), and the loop only advances while `count < maximum` (≤ 65 839), so no
/// sum exceeds ~200 000. Out-of-range offsets go through `Py`, which mirrors Python slicing.
fn extract_extension_info(
    d: &Py<'_>,
    counter: usize,
    server_hello_length: usize,
) -> Result<String, PyErr> {
    let inner = || -> Result<String, PyErr> {
        if d.at(counter + 47)? == 11 {
            return Ok("|".into());
        }
        if d.slice(counter + 50, counter + 53) == b"\x0e\xac\x0b"
            || d.slice(82, 85) == b"\x0f\xf0\x0b"
        {
            return Ok("|".into());
        }
        if counter + 42 >= server_hello_length {
            return Ok("|".into());
        }
        let mut count = 49 + counter;
        let length = py_int_hex(d.slice(counter + 47, counter + 49))?;
        let maximum = length + (count - 1);
        let mut types: Vec<&[u8]> = Vec::new();
        let mut values: Vec<ExtValue<'_>> = Vec::new();
        while count < maximum {
            types.push(d.slice(count, count + 2));
            let ext_length = py_int_hex(d.slice(count + 2, count + 4))?;
            if ext_length == 0 {
                count += 4;
                values.push(ExtValue::EmptyStr);
            } else {
                values.push(ExtValue::Bytes(d.slice(count + 4, count + 4 + ext_length)));
                count += ext_length + 4;
            }
        }
        // find_extension(b"\x00\x10"): ALPN value, skipping its 3 length bytes, UTF-8.
        let mut alpn = String::new();
        if let Some(i) = types.iter().position(|t| *t == b"\x00\x10") {
            match values.get(i) {
                // `"".decode()` raises AttributeError in the reference.
                Some(ExtValue::EmptyStr) | None => return Err(PyErr::Other),
                Some(ExtValue::Bytes(v)) => {
                    let tail = v.get(3..).unwrap_or(&[]);
                    alpn = std::str::from_utf8(tail)
                        .map_err(|_| PyErr::Other)?
                        .to_owned();
                }
            }
        }
        let mut result = alpn;
        result.push('|');
        let hexes: Vec<String> = types.iter().map(hex::encode).collect();
        result.push_str(&hexes.join("-"));
        Ok(result)
    };
    match inner() {
        Ok(s) => Ok(s),
        Err(PyErr::Index) => Ok("|".into()),
        Err(e) => Err(e),
    }
}

/// `read_packet` from the reference: the per-probe answer string `cipher|version|alpn|exts`,
/// or `|||` when the answer is not a ServerHello (alert, other data, connection failure,
/// any parse exception).
///
/// Offsets are relative to the start of the received bytes, which must begin with the TLS
/// record header, exactly as in the reference. Only the first 1484 bytes are considered.
pub fn probe_answer(answer: &JarmAnswer) -> String {
    let bytes = match answer {
        JarmAnswer::Data { bytes } => bytes.as_slice(),
        JarmAnswer::Timeout | JarmAnswer::Failed => return "|||".into(),
    };
    let bytes = bytes
        .get(..bytes.len().min(MAX_ANSWER_BYTES))
        .unwrap_or(&[]);
    let d = Py(bytes);
    let run = || -> Result<String, PyErr> {
        let first = d.at(0)?;
        if first == 21 {
            return Ok("|||".into());
        }
        if first == 22 && d.at(5)? == 2 {
            let shl = d.slice(3, 5);
            let server_hello_length = shl
                .iter()
                .fold(0usize, |acc, b| acc * 256 + usize::from(*b));
            let counter = usize::from(d.at(43)?);
            let selected_cipher = d.slice(counter + 44, counter + 46);
            let version = d.slice(9, 11);
            let mut jarm = hex::encode(selected_cipher);
            jarm.push('|');
            jarm.push_str(&hex::encode(version));
            jarm.push('|');
            jarm.push_str(&extract_extension_info(&d, counter, server_hello_length)?);
            return Ok(jarm);
        }
        Ok("|||".into())
    };
    run().unwrap_or_else(|_| "|||".into())
}

/// How many bytes of each answer the reference reads (`sock.recv(1484)`).
pub const MAX_ANSWER_BYTES: usize = 1484;

/// `cipher_bytes`: 1-based position in [`HASH_CIPHER_ORDER`] as 2 hex digits, `00` for no
/// cipher, `46` (70) for a cipher not in the list.
fn cipher_bytes(cipher: &str) -> String {
    if cipher.is_empty() {
        return "00".into();
    }
    let pos = HASH_CIPHER_ORDER
        .iter()
        .position(|c| *c == cipher)
        .map_or(HASH_CIPHER_ORDER.len() + 1, |p| p + 1);
    format!("{pos:02x}")
}

/// `version_byte`: `a`–`f` from the 4th hex digit of the version, `0` for none. The reference
/// raises (and aborts the scan) for a 4th character that is not `0`–`5`; we emit `x` instead.
fn version_byte(version: &str) -> char {
    if version.is_empty() {
        return '0';
    }
    match version.chars().nth(3) {
        Some(c @ '0'..='5') => {
            let idx = usize::from(c as u8 - b'0');
            "abcdef".chars().nth(idx).unwrap_or('x')
        }
        _ => 'x',
    }
}

/// `jarm_hash`: the 62-character fuzzy hash of a raw JARM string.
///
/// Like the reference, the raw string is split on `,` and `|`; an answer with fewer than four
/// components (possible only if a server's ALPN contains `,`) makes the reference crash —
/// here the missing components are taken as empty.
///
/// The result has three characters per comma-separated answer plus 32, so it is 62 characters
/// for the standard ten answers.
pub fn jarm_hash(raw: &str) -> String {
    if raw == EMPTY_RAW {
        return "0".repeat(62);
    }
    let mut fuzzy = String::with_capacity(62);
    let mut alpns_and_ext = String::new();
    for handshake in raw.split(',') {
        let comps: Vec<&str> = handshake.split('|').collect();
        let c = |i: usize| comps.get(i).copied().unwrap_or("");
        fuzzy.push_str(&cipher_bytes(c(0)));
        fuzzy.push(version_byte(c(1)));
        alpns_and_ext.push_str(c(2));
        alpns_and_ext.push_str(c(3));
    }
    let sha = sha256_hex(alpns_and_ext.as_bytes());
    fuzzy.push_str(sha.get(..32).unwrap_or(&sha));
    fuzzy
}

/// JARM from the ten answers, in [`super::STANDARD_PROBES`] order. As in the reference, a
/// timeout on any probe blanks the whole fingerprint (62 zeros).
pub fn jarm_from_answers(answers: &[JarmAnswer]) -> Jarm {
    if answers.iter().any(|a| matches!(a, JarmAnswer::Timeout)) {
        return Jarm {
            raw: EMPTY_RAW.into(),
            hash: "0".repeat(62),
        };
    }
    let raw = answers
        .iter()
        .map(probe_answer)
        .collect::<Vec<_>>()
        .join(",");
    let hash = jarm_hash(&raw);
    Jarm { raw, hash }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_raw_hashes_to_zeros() {
        assert_eq!(jarm_hash(EMPTY_RAW), "0".repeat(62));
        let answers = vec![JarmAnswer::Failed; 10];
        let j = jarm_from_answers(&answers);
        assert_eq!(j.raw, EMPTY_RAW);
        assert_eq!(j.hash, "0".repeat(62));
    }

    #[test]
    fn cipher_and_version_bytes() {
        assert_eq!(cipher_bytes(""), "00");
        assert_eq!(cipher_bytes("0004"), "01");
        assert_eq!(cipher_bytes("c02f"), "29");
        assert_eq!(cipher_bytes("1301"), "41");
        assert_eq!(cipher_bytes("1305"), "45");
        assert_eq!(cipher_bytes("abcd"), "46");
        assert_eq!(version_byte("0303"), 'd');
        assert_eq!(version_byte("0304"), 'e');
        assert_eq!(version_byte("0300"), 'a');
        assert_eq!(version_byte(""), '0');
        assert_eq!(version_byte("0309"), 'x');
    }

    #[test]
    fn alerts_and_garbage_give_triple_bar() {
        for bytes in [
            vec![],
            vec![21, 3, 3, 0, 2, 2, 40],
            vec![22, 3, 3],
            b"HTTP/1.1".to_vec(),
        ] {
            assert_eq!(probe_answer(&JarmAnswer::Data { bytes }), "|||");
        }
    }
}
