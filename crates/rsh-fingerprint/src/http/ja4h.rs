//! JA4H HTTP client fingerprint — part of JA4+, FoxIO License 1.1, feature `ja4plus`.
//!
//! `JA4H = a_b_c_d`:
//! * `a` = 2-letter method code + 2-char version + `c`/`n` (Cookie) + `r`/`n` (Referer) +
//!   2-digit header count (Cookie, Referer and HTTP/2 pseudo-headers excluded) + 4-char
//!   primary Accept-Language;
//! * `b` = SHA-256/12 of the header names in wire order (same exclusions), casing kept;
//! * `c` = SHA-256/12 of the sorted cookie names; `d` = of the sorted `name=value` pairs.
//!
//! Implemented from FoxIO's Wireshark plugin (`packet-ja4.c`: method table, language and
//! version decoding) and Zeek scripts (cookie splitting). Where those two disagree on edge
//! cases the README lists the choice made.

use serde::{Deserialize, Serialize};

use super::head::{HttpHead, StartLine};
use crate::fingerprint::{Fingerprint, FingerprintKind};
use crate::hashing::sha256_12_or_zero;

const METHODS: [(&str, &str); 43] = [
    ("ACL", "ac"),
    ("BASELINE-CONTROL", "ba"),
    ("BIND", "bi"),
    ("CHECKIN", "cn"),
    ("CHECKOUT", "ct"),
    ("CONNECT", "co"),
    ("COPY", "cy"),
    ("DELETE", "de"),
    ("GET", "ge"),
    ("HEAD", "he"),
    ("LABEL", "la"),
    ("LINK", "li"),
    ("LOCK", "lo"),
    ("MERGE", "me"),
    ("MKACTIVITY", "ma"),
    ("MKCALENDAR", "mc"),
    ("MKCOL", "ml"),
    ("MKREDIRECTREF", "mr"),
    ("MKWORKSPACE", "mw"),
    ("MOVE", "mo"),
    ("M-SEARCH", "ms"),
    ("NOTIFY", "no"),
    ("OPTIONS", "op"),
    ("PATCH", "pa"),
    ("POST", "po"),
    ("PRI", "pr"),
    ("PROPFIND", "pf"),
    ("PROPPATCH", "pp"),
    ("PURGE", "pr"),
    ("PUT", "pu"),
    ("REBIND", "rb"),
    ("REPORT", "rp"),
    ("SEARCH", "se"),
    ("SUBSCRIBE", "su"),
    ("TRACE", "tr"),
    ("UNBIND", "ub"),
    ("UNCHECKOUT", "uc"),
    ("UNLINK", "ui"),
    ("UNLOCK", "uo"),
    ("UNSUBSCRIBE", "un"),
    ("UPDATE", "up"),
    ("UPDATEREDIRECTREF", "ur"),
    ("VERSION-CONTROL", "ve"),
];

/// JA4H method code; `00` for methods outside the table.
pub fn method_code(method: &str) -> &'static str {
    METHODS
        .iter()
        .find(|(m, _)| m.eq_ignore_ascii_case(method))
        .map_or("00", |(_, c)| c)
}

/// JA4H version code from an HTTP/1 version token (`HTTP/1.1` → `11`, `HTTP/2` → `20`).
pub fn version_code(version: &str) -> String {
    let Some((_, v)) = version.split_once('/') else {
        return "00".into();
    };
    let mut out: String = v
        .chars()
        .filter(|c| *c != '.')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if out.is_empty() {
        return "00".into();
    }
    if out.chars().count() <= 1 {
        out.push('0');
    }
    out
}

/// JA4H language code from an Accept-Language value.
pub fn language_code(value: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::new();
    let mut count = 0usize;
    for &b in value {
        if b == 0 || b == b',' || b == b';' || count >= 4 {
            break;
        }
        if b.is_ascii_whitespace() || b == b'-' {
            continue;
        }
        if b.is_ascii_alphabetic() {
            out.push(char::from(b.to_ascii_lowercase()));
            count += 1;
        } else {
            out.push(char::from(
                HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0'),
            ));
            out.push(char::from(
                HEX.get(usize::from(b & 0x0f)).copied().unwrap_or(b'0'),
            ));
            count += 2;
        }
    }
    while out.len() < 4 {
        out.push('0');
    }
    out.truncate(4);
    out
}

/// JA4H forms.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ja4h {
    /// Hashed form.
    pub ja4h: String,
    /// Raw, cookies sorted.
    pub ja4h_r: String,
    /// Raw, cookies in original order.
    pub ja4h_ro: String,
}

/// Computes JA4H from a method, a version code (`11`, `20`…) and the header fields in wire
/// order (HTTP/2 pseudo-headers may be included; they are skipped).
pub fn ja4h(method: &str, version: &str, headers: &[(Vec<u8>, Vec<u8>)]) -> Ja4h {
    let is = |n: &[u8], want: &str| n.eq_ignore_ascii_case(want.as_bytes());
    let mut names: Vec<String> = Vec::new();
    let mut cookie = false;
    let mut referer = false;
    let mut lang = None;
    let mut cookies: Vec<(String, String)> = Vec::new();
    for (name, value) in headers {
        if name.first() == Some(&b':') || name.is_empty() {
            continue;
        }
        if is(name, "cookie") {
            cookie = true;
            for part in value.split(|b| *b == b';') {
                let pair = String::from_utf8_lossy(part).trim().to_owned();
                if pair.is_empty() {
                    continue;
                }
                let cname = pair.split('=').next().unwrap_or("").to_owned();
                cookies.push((cname, pair));
            }
            continue;
        }
        if is(name, "referer") {
            referer = true;
            continue;
        }
        if lang.is_none() && is(name, "accept-language") {
            lang = Some(language_code(value));
        }
        names.push(String::from_utf8_lossy(name).into_owned());
    }
    let a = format!(
        "{}{}{}{}{:02}{}",
        method_code(method),
        version,
        if cookie { 'c' } else { 'n' },
        if referer { 'r' } else { 'n' },
        names.len().min(99),
        lang.unwrap_or_else(|| "0000".into()),
    );
    let header_list = names.join(",");
    let orig_names = cookies
        .iter()
        .map(|c| c.0.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let orig_pairs = cookies
        .iter()
        .map(|c| c.1.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let mut sorted = cookies.clone();
    sorted.sort();
    let sorted_names = sorted
        .iter()
        .map(|c| c.0.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let sorted_pairs = sorted
        .iter()
        .map(|c| c.1.as_str())
        .collect::<Vec<_>>()
        .join(",");
    Ja4h {
        ja4h: format!(
            "{a}_{}_{}_{}",
            sha256_12_or_zero(&header_list),
            sha256_12_or_zero(&sorted_names),
            sha256_12_or_zero(&sorted_pairs)
        ),
        ja4h_r: format!("{a}_{header_list}_{sorted_names}_{sorted_pairs}"),
        ja4h_ro: format!("{a}_{header_list}_{orig_names}_{orig_pairs}"),
    }
}

/// JA4H of an HTTP/1 request head. Returns `None` for a response head.
pub fn ja4h_from_head(head: &HttpHead) -> Option<Ja4h> {
    let StartLine::Request {
        method, version, ..
    } = &head.start
    else {
        return None;
    };
    let headers: Vec<(Vec<u8>, Vec<u8>)> = head
        .headers
        .iter()
        .map(|h| (h.name.clone(), h.value.clone()))
        .collect();
    Some(ja4h(method, &version_code(version), &headers))
}

/// JA4H as a uniform [`Fingerprint`] (details: `ja4h_r`, `ja4h_ro`).
pub fn ja4h_fingerprint(j: &Ja4h) -> Fingerprint {
    Fingerprint::new(
        FingerprintKind::Ja4h,
        j.ja4h.clone(),
        Some(j.ja4h_r.clone()),
    )
    .with_detail("ja4h_r", j.ja4h_r.clone())
    .with_detail("ja4h_ro", j.ja4h_ro.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes() {
        assert_eq!(method_code("GET"), "ge");
        assert_eq!(method_code("get"), "ge");
        assert_eq!(method_code("CHECKIN"), "cn");
        assert_eq!(method_code("BREW"), "00");
        assert_eq!(version_code("HTTP/1.1"), "11");
        assert_eq!(version_code("HTTP/1.0"), "10");
        assert_eq!(version_code("HTTP/2"), "20");
        assert_eq!(version_code(""), "00");
        assert_eq!(language_code(b"en-US,en;q=0.9"), "enus");
        assert_eq!(language_code(b"fr"), "fr00");
        assert_eq!(language_code(b"de;q=1"), "de00");
        assert_eq!(language_code(b"*"), "2a00");
        assert_eq!(language_code(b""), "0000");
    }
}
