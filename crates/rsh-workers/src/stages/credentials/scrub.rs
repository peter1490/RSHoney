//! Removing every copy of an attempted secret from the rest of the event.
//!
//! rsh-credintel seals the secret of the credential section; but the same secret often also
//! sits elsewhere in the event the producer sent: an `Authorization` header, a `PASS` line, a
//! form body field, a URL query. This module finds those copies (literally, base64-wrapped as
//! in HTTP Basic and SASL PLAIN/LOGIN, percent-encoded) and replaces them with
//! [`REDACTED`]. Every replacement is counted; nothing is logged.

use base64_lite::encode as b64;
use rsh_base::{CapturedCredential, CapturedSecret};
use serde_json::Value;

/// What replaces a secret.
pub const REDACTED: &str = "[redacted]";

/// Substrings shorter than this are only replaced when they make up a whole value (a short
/// password would otherwise erase unrelated text).
pub const MIN_SUBSTRING: usize = 4;

/// Most needles derived from one credential.
const MAX_NEEDLES: usize = 16;

/// Overwrites a string that held (or may have held) a secret, then frees it.
pub fn wipe(mut s: String) {
    use zeroize::Zeroize;
    s.zeroize();
}

/// The textual forms of a credential's secret that must not survive outside the credential
/// section. Zeroised when dropped.
#[derive(Default)]
pub struct Needles {
    items: Vec<String>,
}

impl Drop for Needles {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for s in &mut self.items {
            s.zeroize();
        }
    }
}

impl std::fmt::Debug for Needles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Needles")
            .field("count", &self.items.len())
            .finish()
    }
}

impl Needles {
    /// The forms of `c`'s secret.
    pub fn of(c: &CapturedCredential) -> Self {
        let mut n = Self::default();
        let user = c.username.as_deref().unwrap_or("");
        match &c.secret {
            CapturedSecret::Plaintext { password } => n.password(user, password.as_bytes()),
            CapturedSecret::PlaintextBytes { password } => n.password(user, password),
            CapturedSecret::Hash { value, .. } => n.push(value.clone()),
            CapturedSecret::ChallengeResponse {
                response,
                crackable,
                ..
            } => {
                if let Some(c) = crackable {
                    n.push(c.clone());
                }
                if !response.is_empty() {
                    n.push(hex::encode(response));
                    n.push(hex::encode_upper(response));
                    n.push(b64(response));
                }
            }
            CapturedSecret::PublicKey { .. } | CapturedSecret::None => {}
        }
        n
    }

    fn password(&mut self, user: &str, pw: &[u8]) {
        if pw.is_empty() {
            return;
        }
        use zeroize::Zeroize;
        if let Ok(s) = std::str::from_utf8(pw) {
            self.push(s.to_owned());
            let mut pct = percent_encode(s);
            if pct != s {
                self.push(pct.clone());
                self.push(pct.replace("%20", "+"));
            }
            pct.zeroize();
        }
        let mut basic = user.as_bytes().to_vec();
        basic.push(b':');
        basic.extend_from_slice(pw);
        self.push(b64(&basic));
        basic.zeroize();
        // SASL PLAIN without and with an authorisation identity equal to the user.
        let mut plain = vec![0u8];
        plain.extend_from_slice(user.as_bytes());
        plain.push(0);
        plain.extend_from_slice(pw);
        self.push(b64(&plain));
        let mut plain2 = user.as_bytes().to_vec();
        plain2.extend_from_slice(&plain);
        self.push(b64(&plain2));
        plain.zeroize();
        plain2.zeroize();
        // SASL LOGIN sends the password alone, base64.
        self.push(b64(pw));
    }

    fn push(&mut self, mut s: String) {
        if !s.is_empty() && self.items.len() < MAX_NEEDLES && !self.items.contains(&s) {
            self.items.push(s);
        } else {
            use zeroize::Zeroize;
            s.zeroize();
        }
    }

    /// No needle.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Replaces every occurrence in `s`; returns the number of replacements.
    pub fn scrub_str(&self, s: &mut String) -> usize {
        let mut n = 0;
        for needle in &self.items {
            if s.as_str() == needle.as_str() {
                wipe(std::mem::replace(s, REDACTED.to_owned()));
                return n + 1;
            }
            if needle.len() >= MIN_SUBSTRING && s.contains(needle.as_str()) {
                n += s.matches(needle.as_str()).count();
                let clean = s.replace(needle.as_str(), REDACTED);
                wipe(std::mem::replace(s, clean));
            }
        }
        n
    }

    /// Replaces every occurrence in the strings (and object keys are left alone) of `v`,
    /// skipping the object at `skip` (a path of keys from the root). Returns the count.
    pub fn scrub_value(&self, v: &mut Value, skip: &[&str]) -> usize {
        if skip.is_empty() {
            return self.walk(v, &[], 0);
        }
        self.walk(v, &[skip], 0)
    }

    /// Like [`Needles::scrub_value`], skipping every value at one of `skips` (paths of keys
    /// from the root).
    pub fn scrub_value_except(&self, v: &mut Value, skips: &[&[&str]]) -> usize {
        self.walk(v, skips, 0)
    }

    fn walk(&self, v: &mut Value, skips: &[&[&str]], depth: usize) -> usize {
        // serde_json's own recursion limit bounds the depth of anything parsed; this is a
        // second guard for values built in memory.
        if depth > 256 {
            return 0;
        }
        match v {
            Value::String(s) => self.scrub_str(s),
            Value::Array(a) => a.iter_mut().map(|x| self.walk(x, &[], depth + 1)).sum(),
            Value::Object(o) => {
                let mut n = 0;
                for (k, x) in o.iter_mut() {
                    let mut sub: Vec<&[&str]> = Vec::new();
                    let mut skipped = false;
                    for path in skips {
                        if let Some((first, rest)) = path.split_first()
                            && first == k
                        {
                            if rest.is_empty() {
                                skipped = true;
                            } else {
                                sub.push(rest);
                            }
                        }
                    }
                    if !skipped {
                        n += self.walk(x, &sub, depth + 1);
                    }
                }
                n
            }
            _ => 0,
        }
    }
}

/// Fields of an event that its producer sets and an attacker never writes: they are not
/// scrubbed, so that a guessed password equal to a protocol name (`redis` on a Redis decoy)
/// cannot erase what the session was (`network.protocol`, `event.dataset`). Attacker-written
/// text (`event.original`, `user.name`, URLs, lines, bodies) is still scrubbed.
pub const PRODUCER_FIELDS: &[&[&str]] = &[
    &["rshoney", "credential"],
    &["event", "dataset"],
    &["event", "kind"],
    &["event", "category"],
    &["event", "type"],
    &["event", "module"],
    &["event", "id"],
    &["network", "protocol"],
    &["network", "transport"],
    &["network", "type"],
    &["rshoney", "decoy"],
    &["rshoney", "session"],
];

/// Percent-encodes everything outside the URL-unreserved set.
fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Replaces the credentials part of an authorisation header value, keeping the scheme word.
pub fn redact_auth_value(v: &str) -> String {
    match v.trim_start().split_once(' ') {
        Some((scheme, _)) if !scheme.is_empty() && scheme.len() <= 32 => {
            format!("{scheme} {REDACTED}")
        }
        _ => REDACTED.to_owned(),
    }
}

/// Minimal standard base64 (with padding), to avoid a dependency for a few calls.
mod base64_lite {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    /// Encodes `input`.
    pub fn encode(input: &[u8]) -> String {
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b = [
                chunk.first().copied().unwrap_or(0),
                chunk.get(1).copied().unwrap_or(0),
                chunk.get(2).copied().unwrap_or(0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            let idx = |shift: u32| usize::try_from((n >> shift) & 63).unwrap_or(0);
            let sym = |i: usize| char::from(ALPHABET.get(i).copied().unwrap_or(b'A'));
            out.push(sym(idx(18)));
            out.push(sym(idx(12)));
            out.push(if chunk.len() > 1 { sym(idx(6)) } else { '=' });
            out.push(if chunk.len() > 2 { sym(idx(0)) } else { '=' });
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cred(pw: &str) -> CapturedCredential {
        CapturedCredential {
            mechanism: "password".into(),
            username: Some("admin".into()),
            domain: None,
            workstation: None,
            secret: CapturedSecret::Plaintext {
                password: pw.into(),
            },
        }
    }

    /// The seam the dev demo hit: `AUTH redis` on a Redis decoy turned the session's
    /// protocol into the redaction marker. Producer-set fields stay; attacker text does not.
    #[test]
    fn a_password_equal_to_the_protocol_name_leaves_the_protocol_alone() {
        let n = Needles::of(&cred("redis"));
        let mut v = serde_json::json!({
            "event": {"dataset": "redis", "kind": "event", "original": "AUTH redis"},
            "network": {"protocol": "redis", "transport": "tcp"},
            "rshoney": {
                "credential": {"secret": "redis"},
                "decoy": {"id": "dcy_x", "profile": "redis"},
                "line": {"raw": "AUTH redis", "argument": "redis"}
            },
            "user": {"name": "redis"}
        });
        let count = n.scrub_value_except(&mut v, PRODUCER_FIELDS);
        assert_eq!(v["network"]["protocol"], "redis");
        assert_eq!(v["event"]["dataset"], "redis");
        assert_eq!(v["rshoney"]["decoy"]["profile"], "redis");
        assert_eq!(v["rshoney"]["credential"]["secret"], "redis");
        assert_eq!(v["event"]["original"], "AUTH [redacted]");
        assert_eq!(v["rshoney"]["line"]["raw"], "AUTH [redacted]");
        assert_eq!(v["rshoney"]["line"]["argument"], "[redacted]");
        assert_eq!(v["user"]["name"], "[redacted]");
        assert_eq!(count, 4);
    }

    #[test]
    fn base64_matches_reference() {
        assert_eq!(base64_lite::encode(b""), "");
        assert_eq!(base64_lite::encode(b"f"), "Zg==");
        assert_eq!(base64_lite::encode(b"fo"), "Zm8=");
        assert_eq!(base64_lite::encode(b"foo"), "Zm9v");
        assert_eq!(base64_lite::encode(b"admin:secret"), "YWRtaW46c2VjcmV0");
    }

    #[test]
    fn scrubs_literal_basic_and_percent_forms() {
        let n = Needles::of(&cred("p@ss word!"));
        let mut v = serde_json::json!({
            "a": "user=admin&pw=p%40ss+word%21",
            "b": ["Basic YWRtaW46cEBzcyB3b3JkIQ=="],
            "c": {"d": "PASS p@ss word!"},
            "rshoney": {"credential": {"secret": "p@ss word!"}}
        });
        let count = n.scrub_value(&mut v, &["rshoney", "credential"]);
        assert_eq!(count, 3);
        let s = v.to_string();
        assert!(!s.contains("p%40ss"));
        assert!(!s.contains("YWRtaW46cEBzcyB3b3JkIQ=="));
        assert!(s.contains("PASS [redacted]"));
        // The skipped section is left for the caller.
        assert!(s.contains("\"secret\":\"p@ss word!\""));
    }

    #[test]
    fn short_secrets_only_whole_values() {
        let n = Needles::of(&cred("ab"));
        let mut s = "about".to_owned();
        assert_eq!(n.scrub_str(&mut s), 0);
        assert_eq!(s, "about");
        let mut s = "ab".to_owned();
        assert_eq!(n.scrub_str(&mut s), 1);
        assert_eq!(s, REDACTED);
    }

    #[test]
    fn auth_header_keeps_scheme() {
        assert_eq!(redact_auth_value("Basic Zm9vOmJhcg=="), "Basic [redacted]");
        assert_eq!(redact_auth_value("token"), "[redacted]");
    }
}
