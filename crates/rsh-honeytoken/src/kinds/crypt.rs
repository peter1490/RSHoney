//! Password-hash computations: SHA-512-crypt, SHA-256-crypt and MD5-crypt (crypt(3) `$6$` /
//! `$5$` / `$1$`), yescrypt's crypt64 codec,
//! PBKDF2-HMAC-SHA-256, NTLM, MySQL native and plain digests. bcrypt uses the `bcrypt` crate.
//!
//! These operate on platform-generated honey passwords only, never on attacker input.

use hmac::Mac;
use md4::Md4;
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

use crate::error::{HoneytokenError, Result};
use crate::keys::new_mac;

const ITOA64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn to64(out: &mut String, mut v: u32, n: usize) {
    for _ in 0..n {
        let c = ITOA64.get((v & 0x3f) as usize).copied().unwrap_or(b'.');
        out.push(char::from(c));
        v >>= 6;
    }
}

fn byte(d: &[u8], i: usize) -> u32 {
    u32::from(d.get(i).copied().unwrap_or(0))
}

/// Default SHA-crypt rounds.
pub const SHA_CRYPT_DEFAULT_ROUNDS: u32 = 5000;

/// SHA-512-crypt (`$6$`), per the SHA-crypt specification. `rounds: None` uses 5000 and
/// omits the `rounds=` field; `Some(r)` is clamped to 1000..=999 999 999 and written out.
pub fn sha512_crypt(password: &[u8], salt: &[u8], rounds: Option<u32>) -> String {
    let salt = salt.get(..salt.len().min(16)).unwrap_or_default();
    let r = rounds.map_or(SHA_CRYPT_DEFAULT_ROUNDS, |r| r.clamp(1000, 999_999_999));
    let pw = password;

    let b = Sha512::new()
        .chain_update(pw)
        .chain_update(salt)
        .chain_update(pw)
        .finalize();

    let mut a = Sha512::new().chain_update(pw).chain_update(salt);
    let mut cnt = pw.len();
    while cnt > 64 {
        a.update(b);
        cnt -= 64;
    }
    a.update(b.get(..cnt).unwrap_or_default());
    let mut cnt = pw.len();
    while cnt > 0 {
        if cnt & 1 != 0 {
            a.update(b);
        } else {
            a.update(pw);
        }
        cnt >>= 1;
    }
    let a = a.finalize();

    let mut dp = Sha512::new();
    for _ in 0..pw.len() {
        dp.update(pw);
    }
    let dp = dp.finalize();
    let p: Vec<u8> = dp.iter().copied().cycle().take(pw.len()).collect();

    let mut ds = Sha512::new();
    for _ in 0..(16 + byte(&a, 0)) {
        ds.update(salt);
    }
    let ds = ds.finalize();
    let s: Vec<u8> = ds.iter().copied().cycle().take(salt.len()).collect();

    let mut c = a.to_vec();
    for i in 0..r {
        let mut h = Sha512::new();
        if i & 1 != 0 {
            h.update(&p);
        } else {
            h.update(&c);
        }
        if i % 3 != 0 {
            h.update(&s);
        }
        if i % 7 != 0 {
            h.update(&p);
        }
        if i & 1 != 0 {
            h.update(&c);
        } else {
            h.update(&p);
        }
        c = h.finalize().to_vec();
    }

    let mut out = String::from("$6$");
    if rounds.is_some() {
        out.push_str(&format!("rounds={r}$"));
    }
    out.push_str(&String::from_utf8_lossy(salt));
    out.push('$');
    for k in 0..21usize {
        let (x, y, z) = (k, k + 21, k + 42);
        let (i0, i1, i2) = match k % 3 {
            0 => (x, y, z),
            1 => (y, z, x),
            _ => (z, x, y),
        };
        to64(
            &mut out,
            (byte(&c, i0) << 16) | (byte(&c, i1) << 8) | byte(&c, i2),
            4,
        );
    }
    to64(&mut out, byte(&c, 63), 2);
    out
}

/// SHA-256-crypt (`$5$`), per the SHA-crypt specification. `rounds: None` uses 5000 and
/// omits the `rounds=` field; `Some(r)` is clamped to 1000..=999 999 999 and written out.
pub fn sha256_crypt(password: &[u8], salt: &[u8], rounds: Option<u32>) -> String {
    let salt = salt.get(..salt.len().min(16)).unwrap_or_default();
    let r = rounds.map_or(SHA_CRYPT_DEFAULT_ROUNDS, |r| r.clamp(1000, 999_999_999));
    let pw = password;

    let b = Sha256::new()
        .chain_update(pw)
        .chain_update(salt)
        .chain_update(pw)
        .finalize();

    let mut a = Sha256::new().chain_update(pw).chain_update(salt);
    let mut cnt = pw.len();
    while cnt > 32 {
        a.update(b);
        cnt -= 32;
    }
    a.update(b.get(..cnt).unwrap_or_default());
    let mut cnt = pw.len();
    while cnt > 0 {
        if cnt & 1 != 0 {
            a.update(b);
        } else {
            a.update(pw);
        }
        cnt >>= 1;
    }
    let a = a.finalize();

    let mut dp = Sha256::new();
    for _ in 0..pw.len() {
        dp.update(pw);
    }
    let dp = dp.finalize();
    let p: Vec<u8> = dp.iter().copied().cycle().take(pw.len()).collect();

    let mut ds = Sha256::new();
    for _ in 0..(16 + byte(&a, 0)) {
        ds.update(salt);
    }
    let ds = ds.finalize();
    let s: Vec<u8> = ds.iter().copied().cycle().take(salt.len()).collect();

    let mut c = a.to_vec();
    for i in 0..r {
        let mut h = Sha256::new();
        if i & 1 != 0 {
            h.update(&p);
        } else {
            h.update(&c);
        }
        if i % 3 != 0 {
            h.update(&s);
        }
        if i % 7 != 0 {
            h.update(&p);
        }
        if i & 1 != 0 {
            h.update(&c);
        } else {
            h.update(&p);
        }
        c = h.finalize().to_vec();
    }

    let mut out = String::from("$5$");
    if rounds.is_some() {
        out.push_str(&format!("rounds={r}$"));
    }
    out.push_str(&String::from_utf8_lossy(salt));
    out.push('$');
    for k in 0..10usize {
        let (x, y, z) = (k, k + 10, k + 20);
        let (i0, i1, i2) = match k % 3 {
            0 => (x, y, z),
            1 => (z, x, y),
            _ => (y, z, x),
        };
        to64(
            &mut out,
            (byte(&c, i0) << 16) | (byte(&c, i1) << 8) | byte(&c, i2),
            4,
        );
    }
    to64(&mut out, (byte(&c, 31) << 8) | byte(&c, 30), 3);
    out
}

/// yescrypt's little-endian crypt64 encoding (`encode64` of the reference implementation):
/// each group of up to 3 bytes is read as a little-endian integer and written low 6 bits first.
pub fn encode64_le(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for group in bytes.chunks(3) {
        let mut value = 0u32;
        for (i, b) in group.iter().enumerate() {
            value |= u32::from(*b) << (8 * i);
        }
        let n = match group.len() {
            1 => 2,
            2 => 3,
            _ => 4,
        };
        to64(&mut out, value, n);
    }
    out
}

/// Inverse of [`encode64_le`]; `None` on a character outside crypt64, an impossible length,
/// or non-canonical trailing bits.
pub fn decode64_le(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3 + 2);
    for group in text.chunks(4) {
        let mut value = 0u32;
        for (i, c) in group.iter().enumerate() {
            let v = u32::try_from(ITOA64.iter().position(|a| a == c)?).ok()?;
            value |= v << (6 * i);
        }
        let n = match group.len() {
            2 => 1,
            3 => 2,
            4 => 3,
            _ => return None,
        };
        if value >> (8 * n) != 0 {
            return None;
        }
        for i in 0..n {
            out.push(u8::try_from((value >> (8 * i)) & 0xff).ok()?);
        }
    }
    Some(out)
}

/// MD5-crypt (`$1$`), as in FreeBSD/glibc/OpenSSL.
pub fn md5_crypt(password: &[u8], salt: &[u8]) -> String {
    let salt = salt.get(..salt.len().min(8)).unwrap_or_default();
    let pw = password;
    let alt = Md5::new()
        .chain_update(pw)
        .chain_update(salt)
        .chain_update(pw)
        .finalize();
    let mut ctx = Md5::new()
        .chain_update(pw)
        .chain_update(b"$1$")
        .chain_update(salt);
    let mut pl = pw.len();
    while pl > 0 {
        let n = pl.min(16);
        ctx.update(alt.get(..n).unwrap_or_default());
        pl -= n;
    }
    let mut i = pw.len();
    while i > 0 {
        if i & 1 != 0 {
            ctx.update([0u8]);
        } else {
            ctx.update(pw.get(..1).unwrap_or_default());
        }
        i >>= 1;
    }
    let mut fin = ctx.finalize().to_vec();
    for i in 0..1000u32 {
        let mut c = Md5::new();
        if i & 1 != 0 {
            c.update(pw);
        } else {
            c.update(&fin);
        }
        if i % 3 != 0 {
            c.update(salt);
        }
        if i % 7 != 0 {
            c.update(pw);
        }
        if i & 1 != 0 {
            c.update(&fin);
        } else {
            c.update(pw);
        }
        fin = c.finalize().to_vec();
    }
    let mut out = format!("$1${}$", String::from_utf8_lossy(salt));
    for (a, b, c) in [(0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5)] {
        to64(
            &mut out,
            (byte(&fin, a) << 16) | (byte(&fin, b) << 8) | byte(&fin, c),
            4,
        );
    }
    to64(&mut out, byte(&fin, 11), 2);
    out
}

/// PBKDF2-HMAC-SHA-256 with a 32-byte output (one block).
pub fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32) -> Result<[u8; 32]> {
    if iterations == 0 {
        return Err(HoneytokenError::Descriptor(
            "pbkdf2 iterations must be ≥ 1".into(),
        ));
    }
    let base = new_mac(password)?;
    let mut m = base.clone();
    m.update(salt);
    m.update(&1u32.to_be_bytes());
    let mut u: [u8; 32] = m.finalize().into_bytes().into();
    let mut t = u;
    for _ in 1..iterations {
        let mut m = base.clone();
        m.update(&u);
        u = m.finalize().into_bytes().into();
        for (a, b) in t.iter_mut().zip(u.iter()) {
            *a ^= *b;
        }
    }
    Ok(t)
}

/// NTLM hash: MD4 of the UTF-16LE password, lower-case hex.
pub fn ntlm(password: &str) -> String {
    let utf16: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
    hex::encode(Md4::digest(&utf16))
}

/// MySQL `mysql_native_password` hash: `*` + upper-case hex of SHA1(SHA1(password)).
pub fn mysql_native(password: &[u8]) -> String {
    let inner = Sha1::digest(password);
    format!("*{}", hex::encode_upper(Sha1::digest(inner)))
}

/// Lower-case hex MD5.
pub fn md5_hex(password: &[u8]) -> String {
    hex::encode(Md5::digest(password))
}

/// Lower-case hex SHA-1.
pub fn sha1_hex(password: &[u8]) -> String {
    hex::encode(Sha1::digest(password))
}

/// Lower-case hex SHA-256.
pub fn sha256_hex(password: &[u8]) -> String {
    hex::encode(Sha256::digest(password))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn well_known_unsalted_vectors() {
        // Widely published reference values for the password "password".
        assert_eq!(ntlm("password"), "8846f7eaee8fb117ad06bdd830b7586c");
        assert_eq!(
            mysql_native(b"password"),
            "*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19"
        );
        assert_eq!(md5_hex(b"password"), "5f4dcc3b5aa765d61d8327deb882cf99");
    }

    #[test]
    fn pbkdf2_rfc7914_vector() {
        // RFC 7914 §11: PBKDF2-HMAC-SHA256, P="passwd", S="salt", c=1 (first 32 bytes).
        let dk = pbkdf2_sha256(b"passwd", b"salt", 1).unwrap();
        assert_eq!(
            hex::encode(dk),
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
        );
    }

    #[test]
    fn crypt_shapes() {
        let h = sha512_crypt(b"pw", b"abcdefgh", None);
        assert!(h.starts_with("$6$abcdefgh$"));
        assert_eq!(h.len(), "$6$abcdefgh$".len() + 86);
        let h = sha512_crypt(b"pw", b"abcdefgh", Some(10));
        assert!(h.starts_with("$6$rounds=1000$abcdefgh$"));
        let h = md5_crypt(b"pw", b"abcdefgh");
        assert!(h.starts_with("$1$abcdefgh$"));
        assert_eq!(h.len(), "$1$abcdefgh$".len() + 22);
    }
}
