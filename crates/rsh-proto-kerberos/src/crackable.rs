//! Offline-attack line formats for captured and issued Kerberos material.
//!
//! The layouts follow the example hashes published for the password-audit tools' Kerberos
//! modes, as far as they are known to the authors; compatibility with a given tool version is
//! **not** verified here. Every field taken from the network is escaped: `$`, `:`, `*`, `@`,
//! `\` and non-printable octets become `\xNN`, so a line always splits unambiguously.
//!
//! | Material | Layout |
//! |---|---|
//! | PA-ENC-TIMESTAMP, rc4-hmac | `$krb5pa$23$<user>$<realm>$<salt>$<hex(encrypted timestamp)><hex(checksum)>` |
//! | PA-ENC-TIMESTAMP, AES | `$krb5pa$<etype>$<user>$<realm>$<salt>$<hex(ciphertext with its trailing HMAC)>` |
//! | AS-REP enc-part, rc4-hmac | `$krb5asrep$23$<user>@<realm>:<hex(checksum)>$<hex(rest)>` |
//! | AS-REP enc-part, AES | `$krb5asrep$<etype>$<user>$<realm>$<hex(trailing HMAC)>$<hex(rest)>` |
//! | Ticket enc-part, rc4-hmac | `$krb5tgs$23$*<user>$<realm>$<spn>*$<hex(checksum)>$<hex(rest)>` |
//! | Ticket enc-part, AES | `$krb5tgs$<etype>$<user>$<realm>$*<spn>*$<hex(trailing HMAC)>$<hex(rest)>` |
//!
//! For rc4-hmac the checksum is the first 16 octets of the ciphertext; for AES types the HMAC
//! is the last 12 (SHA-1 types), 16 or 24 (SHA-2 types) octets.

use crate::crypto::Etype;

/// Escapes a field.
pub fn escape_field(v: &[u8]) -> String {
    let mut s = String::with_capacity(v.len());
    for &b in v.iter().take(512) {
        if (0x21..0x7f).contains(&b) && !b"$:*@\\".contains(&b) {
            s.push(char::from(b));
        } else {
            s.push_str(&format!("\\x{b:02x}"));
        }
    }
    s
}

fn split_rc4(cipher: &[u8]) -> Option<(&[u8], &[u8])> {
    if cipher.len() < 24 {
        return None;
    }
    Some(cipher.split_at(16))
}

fn split_aes(e: Etype, cipher: &[u8]) -> Option<(&[u8], &[u8])> {
    let m = e.mac_len();
    if cipher.len() < 16 + m {
        return None;
    }
    let (rest, mac) = cipher.split_at(cipher.len() - m);
    Some((mac, rest))
}

/// Line for a PA-ENC-TIMESTAMP. `None` for types without a known layout.
pub fn pa_enc_timestamp(
    etype: i32,
    user: &[u8],
    realm: &[u8],
    salt: &[u8],
    cipher: &[u8],
) -> Option<String> {
    let e = Etype::from_id(etype)?;
    let (u, r, s) = (escape_field(user), escape_field(realm), escape_field(salt));
    match e {
        Etype::Rc4Hmac => {
            let (chk, enc) = split_rc4(cipher)?;
            Some(format!(
                "$krb5pa$23${u}${r}${s}${}{}",
                hex::encode(enc),
                hex::encode(chk)
            ))
        }
        _ => {
            if cipher.len() < 16 + e.mac_len() {
                return None;
            }
            Some(format!(
                "$krb5pa${etype}${u}${r}${s}${}",
                hex::encode(cipher)
            ))
        }
    }
}

/// Line for an AS-REP enc-part.
pub fn as_rep(etype: i32, user: &[u8], realm: &[u8], cipher: &[u8]) -> Option<String> {
    let e = Etype::from_id(etype)?;
    let (u, r) = (escape_field(user), escape_field(realm));
    match e {
        Etype::Rc4Hmac => {
            let (chk, rest) = split_rc4(cipher)?;
            Some(format!(
                "$krb5asrep$23${u}@{r}:{}${}",
                hex::encode(chk),
                hex::encode(rest)
            ))
        }
        _ => {
            let (mac, rest) = split_aes(e, cipher)?;
            Some(format!(
                "$krb5asrep${etype}${u}${r}${}${}",
                hex::encode(mac),
                hex::encode(rest)
            ))
        }
    }
}

/// Line for a ticket enc-part (service ticket).
pub fn tgs_rep(etype: i32, user: &[u8], realm: &[u8], spn: &[u8], cipher: &[u8]) -> Option<String> {
    let e = Etype::from_id(etype)?;
    let (u, r, s) = (escape_field(user), escape_field(realm), escape_field(spn));
    match e {
        Etype::Rc4Hmac => {
            let (chk, rest) = split_rc4(cipher)?;
            Some(format!(
                "$krb5tgs$23$*{u}${r}${s}*${}${}",
                hex::encode(chk),
                hex::encode(rest)
            ))
        }
        _ => {
            let (mac, rest) = split_aes(e, cipher)?;
            Some(format!(
                "$krb5tgs${etype}${u}${r}$*{s}*${}${}",
                hex::encode(mac),
                hex::encode(rest)
            ))
        }
    }
}

/// Splits a line produced by this module back into (etype, fields, ciphertext as sent on the
/// wire). For tests and for downstream verification.
pub fn parse_pa_enc_timestamp(line: &str) -> Option<(i32, Vec<String>, Vec<u8>)> {
    let rest = line.strip_prefix("$krb5pa$")?;
    let mut parts = rest.split('$');
    let etype: i32 = parts.next()?.parse().ok()?;
    let user = parts.next()?.to_owned();
    let realm = parts.next()?.to_owned();
    let salt = parts.next()?.to_owned();
    let data = hex::decode(parts.next()?).ok()?;
    if parts.next().is_some() {
        return None;
    }
    let cipher = if etype == 23 {
        if data.len() < 24 {
            return None;
        }
        let (enc, chk) = data.split_at(data.len() - 16);
        [chk, enc].concat()
    } else {
        data
    };
    Some((etype, vec![user, realm, salt], cipher))
}

/// Reverses [`escape_field`].
pub fn unescape_field(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while let Some(&c) = b.get(i) {
        if c == b'\\'
            && b.get(i + 1) == Some(&b'x')
            && let Some(h) = b
                .get(i + 2..i + 4)
                .and_then(|h| std::str::from_utf8(h).ok())
            && let Ok(v) = u8::from_str_radix(h, 16)
        {
            out.push(v);
            i += 4;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping_round_trips_and_isolates_separators() {
        let nasty = b"a$b:c*d@e\\f\x00g h";
        let e = escape_field(nasty);
        assert!(!e.contains('$') && !e.contains(':') && !e.contains('*') && !e.contains(' '));
        assert_eq!(unescape_field(&e), nasty.to_vec());
    }

    #[test]
    fn rc4_pa_line_reorders_and_parses_back() {
        let cipher: Vec<u8> = (0..52u8).collect();
        let line = pa_enc_timestamp(23, b"u", b"R", b"", &cipher).unwrap_or_default();
        assert!(line.starts_with("$krb5pa$23$u$R$$"));
        let (e, f, c) = parse_pa_enc_timestamp(&line).unwrap_or_else(|| panic!("{line}"));
        assert_eq!((e, f[0].as_str(), c), (23, "u", cipher.clone()));
        assert!(pa_enc_timestamp(23, b"u", b"R", b"", &[0; 10]).is_none());
        assert!(pa_enc_timestamp(99, b"u", b"R", b"", &cipher).is_none());
    }
}
