//! The authentication policy built from a persona's accounts.
//!
//! An account accepts a service when it lists it (or `*`) and is not disabled. A credential
//! is accepted when its user name (case-insensitive) and domain (when both sides give one)
//! match and its secret proves the account's password:
//!
//! * a clear-text password (or the same bytes) equal to the account's;
//! * a challenge–response whose scheme has a [`ProofVerifier`]: built in for `cram-md5`,
//!   `apop`, `ntlmv2`, `ntlmv1`, `ntlmv1-ess`, `lm` and HTTP Digest (`http-digest-md5`,
//!   `-md5-sess`, `-sha-256`, `-sha-256-sess`, RFC 7616); services add the schemes of their
//!   engines with [`HoneyAuth::with_verifier`]. The verifier gets the password inside
//!   [`HoneyAuth`] and returns only a yes or no.
//!
//! Every other secret is rejected. Decisions are immediate (an in-memory table), which NTLM
//! verification requires. The clear password never leaves this module through the farm's own
//! code: services ask [`HoneyAuth::decide`], [`HoneyAuth::has_password`] or
//! [`HoneyAuth::accept_engine_verified`].
//!
//! **Redaction.** Attackers type honey passwords where they found them: in SQL statements,
//! Redis arguments, shell command lines, file names. Text a service publishes (events, logs)
//! goes through [`HoneyAuth::redact`] (or [`HoneyAuth::redact_bytes`]), which replaces every
//! occurrence of any persona account's password — enabled or disabled, as a substring
//! anywhere — with [`REDACTED`]. It returns only the redacted text, never the password, and
//! logs nothing. Only [`AuthPolicy::known_password`], which rsh-base
//! defines and some engines call to derive protocol keys (NTLM session keys, SNMPv3, IKE,
//! Kerberos, database handshakes), still returns it, to the engine alone; see the crate
//! README for the cross-crate request that would remove it.

use std::collections::BTreeMap;
use std::sync::Arc;

use rsh_base::{AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo};
use rsh_core::persona::Persona;
use rsh_proto_ntlm::crypto::{desl, hmac_md5, lm_hash, md5, nt_hash, ntowf_v2};

/// Checks a challenge–response proof against a candidate password.
pub trait ProofVerifier: Send + Sync + 'static {
    /// Whether `response` is what `password` yields for `challenge` in this scheme. `cred`
    /// carries the user and domain the client declared. Must not panic on any input.
    fn verify(
        &self,
        password: &str,
        cred: &CapturedCredential,
        challenge: &[u8],
        response: &[u8],
    ) -> bool;
}

impl<F> ProofVerifier for F
where
    F: Fn(&str, &CapturedCredential, &[u8], &[u8]) -> bool + Send + Sync + 'static,
{
    fn verify(
        &self,
        password: &str,
        cred: &CapturedCredential,
        challenge: &[u8],
        response: &[u8],
    ) -> bool {
        self(password, cred, challenge, response)
    }
}

#[derive(Clone)]
struct Entry {
    username: String,
    domain: Option<String>,
    password: Option<String>,
    honey: bool,
    services: Vec<String>,
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Entry")
            .field("username", &self.username)
            .field("domain", &self.domain)
            .field("has_password", &self.password.is_some())
            .field("honey", &self.honey)
            .field("services", &self.services)
            .finish()
    }
}

/// What replaces a persona account's password in published text.
pub const REDACTED: &str = "[redacted]";

/// Accept/reject verdicts from the persona's account table.
#[derive(Clone)]
pub struct HoneyAuth {
    accounts: Arc<Vec<Entry>>,
    verifiers: Arc<BTreeMap<String, Arc<dyn ProofVerifier>>>,
    /// Every account's password (disabled accounts included), longest first: what
    /// [`HoneyAuth::redact`] removes.
    secrets: Arc<Vec<Needle>>,
}

impl std::fmt::Debug for HoneyAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HoneyAuth")
            .field("accounts", &self.accounts)
            .field("schemes", &self.verifiers.keys().collect::<Vec<_>>())
            .field("redacted_secrets", &self.secrets.len())
            .finish()
    }
}

impl Default for HoneyAuth {
    fn default() -> Self {
        Self {
            accounts: Arc::new(Vec::new()),
            verifiers: Arc::new(builtin_verifiers()),
            secrets: Arc::new(Vec::new()),
        }
    }
}

/// A password to find in text, with its KMP failure table (linear-time search whatever the
/// input).
#[derive(Clone)]
struct Needle {
    bytes: Box<[u8]>,
    fail: Box<[usize]>,
}

impl Needle {
    fn new(bytes: &[u8]) -> Self {
        let mut fail = vec![0usize; bytes.len()];
        let mut k = 0usize;
        for i in 1..bytes.len() {
            let (Some(&b), Some(_)) = (bytes.get(i), fail.get(i)) else {
                break;
            };
            while k > 0 && bytes.get(k) != Some(&b) {
                k = fail.get(k.saturating_sub(1)).copied().unwrap_or(0);
            }
            if bytes.get(k) == Some(&b) {
                k = k.saturating_add(1);
            }
            if let Some(slot) = fail.get_mut(i) {
                *slot = k;
            }
        }
        Self {
            bytes: bytes.into(),
            fail: fail.into(),
        }
    }

    /// Pushes the byte range of every occurrence (overlapping ones included) in `hay`.
    fn find_all(&self, hay: &[u8], out: &mut Vec<(usize, usize)>) {
        let n = self.bytes.len();
        if n == 0 || hay.len() < n {
            return;
        }
        let mut k = 0usize;
        for (i, &b) in hay.iter().enumerate() {
            while k > 0 && self.bytes.get(k) != Some(&b) {
                k = self.fail.get(k.saturating_sub(1)).copied().unwrap_or(0);
            }
            if self.bytes.get(k) == Some(&b) {
                k = k.saturating_add(1);
            }
            if k == n {
                let end = i.saturating_add(1);
                out.push((end.saturating_sub(n), end));
                k = self.fail.get(n.saturating_sub(1)).copied().unwrap_or(0);
            }
        }
    }
}

/// The ranges of `hay` to redact: every occurrence of every needle, overlaps merged, in
/// order.
fn secret_ranges(needles: &[Needle], hay: &[u8]) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    for n in needles {
        n.find_all(hay, &mut found);
    }
    if found.is_empty() {
        return found;
    }
    found.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(found.len());
    for (s, e) in found {
        match merged.last_mut() {
            Some(last) if s < last.1 => last.1 = last.1.max(e),
            _ => merged.push((s, e)),
        }
    }
    merged
}

/// `hay` with `ranges` replaced by [`REDACTED`].
fn splice(hay: &[u8], ranges: &[(usize, usize)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hay.len());
    let mut at = 0usize;
    for &(s, e) in ranges {
        out.extend_from_slice(hay.get(at..s).unwrap_or_default());
        out.extend_from_slice(REDACTED.as_bytes());
        at = e;
    }
    out.extend_from_slice(hay.get(at..).unwrap_or_default());
    out
}

fn same(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

impl HoneyAuth {
    /// The table of `persona`'s enabled accounts, with the built-in verifiers.
    pub fn from_persona(persona: &Persona) -> Self {
        let accounts = persona
            .accounts
            .iter()
            .filter(|a| !a.disabled)
            .map(|a| Entry {
                username: a.username.clone(),
                domain: a.domain.clone(),
                password: a.password.clone(),
                honey: a.honey,
                services: a.services.clone(),
            })
            .collect();
        let mut secrets: Vec<&str> = persona
            .accounts
            .iter()
            .filter_map(|a| a.password.as_deref())
            .filter(|p| !p.is_empty())
            .collect();
        secrets.sort_unstable_by(|a, b| b.len().cmp(&a.len()).then(a.cmp(b)));
        secrets.dedup();
        // So that no length limit keeps the start of one.
        secrets.iter().for_each(|p| super::redact::register(p));
        Self {
            accounts: Arc::new(accounts),
            secrets: Arc::new(
                secrets
                    .into_iter()
                    .map(|p| Needle::new(p.as_bytes()))
                    .collect(),
            ),
            ..Self::default()
        }
    }

    /// Whether the persona has any password to redact.
    pub fn has_secrets(&self) -> bool {
        !self.secrets.is_empty()
    }

    /// `text` with every occurrence of a persona account's password (any account, enabled
    /// or not, anywhere in the text) replaced by [`REDACTED`], or `None` when it holds none.
    /// Linear in the length of `text` per account; never logs.
    pub fn redact(&self, text: &str) -> Option<String> {
        let ranges = secret_ranges(&self.secrets, text.as_bytes());
        if ranges.is_empty() {
            return None;
        }
        // Passwords are UTF-8 and UTF-8 is self-synchronising: every match starts and ends on
        // a character boundary, so the result is UTF-8 too.
        Some(String::from_utf8_lossy(&splice(text.as_bytes(), &ranges)).into_owned())
    }

    /// [`Self::redact`], or `text` itself when it holds no password.
    pub fn redacted<'a>(&self, text: &'a str) -> std::borrow::Cow<'a, str> {
        match self.redact(text) {
            Some(r) => std::borrow::Cow::Owned(r),
            None => std::borrow::Cow::Borrowed(text),
        }
    }

    /// [`Self::redact`] for owned text.
    pub fn redact_owned(&self, text: String) -> String {
        self.redact(&text).unwrap_or(text)
    }

    /// [`Self::redact`] over bytes (arguments of binary protocols), or `None` when they hold
    /// no password.
    pub fn redact_bytes(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        let ranges = secret_ranges(&self.secrets, bytes);
        (!ranges.is_empty()).then(|| splice(bytes, &ranges))
    }

    /// Whether `text` holds a persona account's password anywhere.
    pub fn contains_password(&self, text: &[u8]) -> bool {
        !secret_ranges(&self.secrets, text).is_empty()
    }

    /// Redacts every string of a JSON value in place (keys too). Returns whether something
    /// was redacted.
    pub fn redact_json(&self, value: &mut serde_json::Value) -> bool {
        use serde_json::Value;
        if self.secrets.is_empty() {
            return false;
        }
        match value {
            Value::String(s) => match self.redact(s) {
                Some(r) => {
                    *s = r;
                    true
                }
                None => false,
            },
            Value::Array(items) => items
                .iter_mut()
                .fold(false, |acc, v| self.redact_json(v) | acc),
            Value::Object(map) => {
                let mut changed = false;
                if map.keys().any(|k| self.contains_password(k.as_bytes())) {
                    let old = std::mem::take(map);
                    for (k, v) in old {
                        let k = self.redact(&k).unwrap_or(k);
                        map.insert(k, v);
                    }
                    changed = true;
                }
                map.values_mut()
                    .fold(changed, |acc, v| self.redact_json(v) | acc)
            }
            _ => false,
        }
    }

    /// This policy with `verifier` for challenge–responses of `scheme` (case-insensitive;
    /// replaces a verifier of the same scheme, built-in ones included).
    #[must_use]
    pub fn with_verifier(mut self, scheme: &str, verifier: Arc<dyn ProofVerifier>) -> Self {
        let mut v = (*self.verifiers).clone();
        v.insert(scheme.to_ascii_lowercase(), verifier);
        self.verifiers = Arc::new(v);
        self
    }

    /// Whether challenge–responses of `scheme` are verified.
    pub fn verifies(&self, scheme: &str) -> bool {
        self.verifiers.contains_key(&scheme.to_ascii_lowercase())
    }

    fn find(&self, service: &str, user: &str, domain: Option<&str>) -> Option<&Entry> {
        self.accounts.iter().find(|a| {
            same(&a.username, user)
                && a.services.iter().any(|s| s == "*" || same(s, service))
                && match (&a.domain, domain) {
                    (Some(x), Some(y)) => same(x, y),
                    _ => true,
                }
        })
    }

    /// Whether an account for `service` named `user` has a password (configuration checks).
    pub fn has_password(&self, service: &str, user: &str, domain: Option<&str>) -> bool {
        self.find(service, user, domain)
            .is_some_and(|e| e.password.is_some())
    }

    /// Whether `user` is a honey account (for any service).
    pub fn is_honey(&self, user: &str) -> bool {
        self.accounts
            .iter()
            .any(|a| a.honey && same(&a.username, user))
    }

    /// Whether `cred` names a honey account.
    pub fn is_honey_credential(&self, cred: &CapturedCredential) -> bool {
        cred.username.as_deref().is_some_and(|u| self.is_honey(u))
    }

    fn accept(entry: &Entry) -> AuthDecision {
        AuthDecision::Accept {
            principal: match &entry.domain {
                Some(d) => format!("{d}\\{}", entry.username),
                None => entry.username.clone(),
            },
        }
    }

    /// The synchronous verdict.
    pub fn decide(&self, service: &str, cred: &CapturedCredential) -> AuthDecision {
        let Some(user) = cred.username.as_deref() else {
            return AuthDecision::Reject;
        };
        let Some(entry) = self.find(service, user, cred.domain.as_deref()) else {
            return AuthDecision::Reject;
        };
        let Some(expected) = entry.password.as_deref() else {
            return AuthDecision::Reject;
        };
        let proven = match &cred.secret {
            CapturedSecret::Plaintext { password } => {
                ct_eq(password.as_bytes(), expected.as_bytes())
            }
            CapturedSecret::PlaintextBytes { password } => ct_eq(password, expected.as_bytes()),
            CapturedSecret::ChallengeResponse {
                scheme,
                challenge,
                response,
                ..
            } => self
                .verifiers
                .get(&scheme.to_ascii_lowercase())
                .is_some_and(|v| v.verify(expected, cred, challenge, response)),
            _ => false,
        };
        if proven {
            Self::accept(entry)
        } else {
            AuthDecision::Reject
        }
    }

    /// The verdict on a proof the engine itself verified against the key the persona holds
    /// for the account (which it obtained through [`AuthPolicy::known_password`]): accepted
    /// when an account for `service` with a password matches the credential's identity.
    pub fn accept_engine_verified(&self, service: &str, cred: &CapturedCredential) -> AuthDecision {
        let Some(user) = cred.username.as_deref() else {
            return AuthDecision::Reject;
        };
        match self.find(service, user, cred.domain.as_deref()) {
            Some(e) if e.password.is_some() => Self::accept(e),
            _ => AuthDecision::Reject,
        }
    }
}

impl AuthPolicy for HoneyAuth {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let d = self.decide(service, credential);
        Box::pin(async move { d })
    }

    fn known_password(&self, service: &str, user: &str, domain: Option<&str>) -> Option<String> {
        self.find(service, user, domain)
            .and_then(|e| e.password.clone())
    }
}

// ---------------------------------------------------------------------------------------------
// Built-in verifiers
// ---------------------------------------------------------------------------------------------

fn builtin_verifiers() -> BTreeMap<String, Arc<dyn ProofVerifier>> {
    let mut m: BTreeMap<String, Arc<dyn ProofVerifier>> = BTreeMap::new();
    m.insert("cram-md5".into(), Arc::new(verify_cram_md5));
    m.insert("apop".into(), Arc::new(verify_apop));
    m.insert("ntlmv2".into(), Arc::new(verify_ntlmv2));
    m.insert("ntlmv1".into(), Arc::new(verify_ntlmv1));
    m.insert("ntlmv1-ess".into(), Arc::new(verify_ntlmv1));
    m.insert("lm".into(), Arc::new(verify_lm));
    for (scheme, algorithm) in [
        ("http-digest-md5", DigestAlgorithm::Md5),
        ("http-digest-md5-sess", DigestAlgorithm::Md5Sess),
        ("http-digest-sha-256", DigestAlgorithm::Sha256),
        ("http-digest-sha-256-sess", DigestAlgorithm::Sha256Sess),
    ] {
        m.insert(
            scheme.into(),
            Arc::new(
                move |p: &str, c: &CapturedCredential, ch: &[u8], r: &[u8]| {
                    verify_http_digest(algorithm, p, c, ch, r)
                },
            ),
        );
    }
    m
}

// ---------------------------------------------------------------------------------------------
// HTTP Digest (RFC 7616)
// ---------------------------------------------------------------------------------------------

/// The hash and session variant of a Digest `algorithm`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DigestAlgorithm {
    Md5,
    Md5Sess,
    Sha256,
    Sha256Sess,
}

impl DigestAlgorithm {
    fn sess(self) -> bool {
        matches!(self, Self::Md5Sess | Self::Sha256Sess)
    }

    /// Lower-case hex of the hash of the parts, joined by `:`.
    fn h(self, parts: &[&[u8]]) -> String {
        let mut joined = Vec::new();
        for (i, p) in parts.iter().enumerate() {
            if i > 0 {
                joined.push(b':');
            }
            joined.extend_from_slice(p);
        }
        match self {
            Self::Md5 | Self::Md5Sess => hex::encode(md5(&[&joined])),
            Self::Sha256 | Self::Sha256Sess => {
                use sha2::Digest as _;
                hex::encode(sha2::Sha256::digest(&joined))
            }
        }
    }
}

/// Most readings of one Digest challenge text tried (a realm, `uri` or `cnonce` may hold
/// colons).
const MAX_DIGEST_READINGS: usize = 16;
/// Most ways of splitting one Digest challenge text examined.
const MAX_DIGEST_SPLITS: usize = 256;
/// Most places the realm may end examined when the credential does not declare it.
const MAX_DIGEST_REALM_ENDS: usize = 8;
/// Longest Digest challenge text read.
const MAX_DIGEST_CHALLENGE: usize = 16 * 1024;

/// The fields of the challenge text the HTTP engine builds:
/// `realm:nonce:method:uri:qop:nc:cnonce`.
struct DigestInputs<'a> {
    realm: &'a [u8],
    nonce: &'a [u8],
    method: &'a [u8],
    uri: &'a [u8],
    qop: &'a [u8],
    nc: &'a [u8],
    cnonce: &'a [u8],
}

fn split_colon(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let i = b.iter().position(|c| *c == b':')?;
    Some((b.get(..i)?, b.get(i.checked_add(1)?..)?))
}

fn colons(b: &[u8]) -> impl Iterator<Item = usize> + '_ {
    b.iter()
        .enumerate()
        .filter(|(_, c)| **c == b':')
        .map(|(i, _)| i)
}

/// Every consistent reading of `challenge`, bounded. The realm is the declared one when the
/// text starts with it, else it ends at one of the first colons (a realm may hold colons);
/// the nonce and method hold none; then `uri` ends at a colon followed by a valid `qop`
/// (`""` or `auth`) and `nc` (`""` with no qop, else 8 hex digits), the rest being the
/// cnonce.
fn digest_readings<'a>(realm_hint: Option<&'a str>, challenge: &'a [u8]) -> Vec<DigestInputs<'a>> {
    let mut out = Vec::new();
    if challenge.len() > MAX_DIGEST_CHALLENGE {
        return out;
    }
    let declared = realm_hint.map(str::as_bytes).and_then(|r| {
        challenge.strip_prefix(r)?.strip_prefix(b":")?;
        Some(r.len())
    });
    let realm_ends: Vec<usize> = match declared {
        Some(n) => vec![n],
        None => colons(challenge).take(MAX_DIGEST_REALM_ENDS).collect(),
    };
    let mut splits = 0usize;
    for end in realm_ends {
        let (Some(realm), Some(rest)) =
            (challenge.get(..end), challenge.get(end.saturating_add(1)..))
        else {
            continue;
        };
        let Some((nonce, rest)) = split_colon(rest) else {
            continue;
        };
        let Some((method, rest)) = split_colon(rest) else {
            continue;
        };
        for i in colons(rest) {
            if out.len() >= MAX_DIGEST_READINGS || splits >= MAX_DIGEST_SPLITS {
                return out;
            }
            splits = splits.saturating_add(1);
            let (Some(uri), Some(after)) = (rest.get(..i), rest.get(i.saturating_add(1)..)) else {
                continue;
            };
            let Some((qop, after)) = split_colon(after) else {
                continue;
            };
            let Some((nc, cnonce)) = split_colon(after) else {
                continue;
            };
            let valid = if qop.is_empty() {
                nc.is_empty() && cnonce.is_empty()
            } else {
                qop.eq_ignore_ascii_case(b"auth")
                    && nc.len() == 8
                    && nc.iter().all(u8::is_ascii_hexdigit)
            };
            if valid {
                out.push(DigestInputs {
                    realm,
                    nonce,
                    method,
                    uri,
                    qop,
                    nc,
                    cnonce,
                });
            }
        }
    }
    out
}

/// RFC 7616 §3.4.1: `response = H(H(A1):nonce:nc:cnonce:qop:H(A2))` with qop `auth`, or
/// `H(H(A1):nonce:H(A2))` without qop (RFC 2069), `A1 = username:realm:password` (for
/// `-sess`, `H(username:realm:password):nonce:cnonce`), `A2 = method:uri`. `auth-int` needs
/// the request body, which the challenge does not carry: it never verifies. The user name is
/// the one declared (`userhash` is not supported).
fn verify_http_digest(
    algorithm: DigestAlgorithm,
    password: &str,
    c: &CapturedCredential,
    challenge: &[u8],
    response: &[u8],
) -> bool {
    let user = c.username.as_deref().unwrap_or_default().as_bytes();
    let lower: Vec<u8> = response.iter().map(u8::to_ascii_lowercase).collect();
    digest_readings(c.domain.as_deref(), challenge)
        .iter()
        .any(|d| {
            let base = algorithm.h(&[user, d.realm, password.as_bytes()]);
            let ha1 = if algorithm.sess() {
                algorithm.h(&[base.as_bytes(), d.nonce, d.cnonce])
            } else {
                base
            };
            let ha2 = algorithm.h(&[d.method, d.uri]);
            let expected = if d.qop.is_empty() {
                algorithm.h(&[ha1.as_bytes(), d.nonce, ha2.as_bytes()])
            } else {
                algorithm.h(&[
                    ha1.as_bytes(),
                    d.nonce,
                    d.nc,
                    d.cnonce,
                    d.qop,
                    ha2.as_bytes(),
                ])
            };
            ct_eq(expected.as_bytes(), &lower)
        })
}

/// Constant-time equality of two byte strings (length is not secret).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Hex digests compared case-insensitively, in constant time.
fn hex_eq(expected: &[u8], response: &[u8]) -> bool {
    let lower: Vec<u8> = response.iter().map(u8::to_ascii_lowercase).collect();
    ct_eq(hex::encode(expected).as_bytes(), &lower)
}

/// RFC 2195: the response is the hex HMAC-MD5 of the challenge keyed by the password.
fn verify_cram_md5(
    password: &str,
    _c: &CapturedCredential,
    challenge: &[u8],
    response: &[u8],
) -> bool {
    hex_eq(&hmac_md5(password.as_bytes(), &[challenge]), response)
}

/// RFC 1939: the response is the hex MD5 of the banner timestamp followed by the password.
fn verify_apop(password: &str, _c: &CapturedCredential, challenge: &[u8], response: &[u8]) -> bool {
    hex_eq(&md5(&[challenge, password.as_bytes()]), response)
}

fn challenge8(challenge: &[u8]) -> Option<[u8; 8]> {
    <[u8; 8]>::try_from(challenge).ok()
}

/// MS-NLMP NTLMv2: the response is `NTProofStr ‖ blob`, `NTProofStr = HMAC-MD5(NTOWFv2,
/// server challenge ‖ blob)`. The domain is tried as given, upper-cased and empty, as
/// clients differ.
fn verify_ntlmv2(
    password: &str,
    c: &CapturedCredential,
    challenge: &[u8],
    response: &[u8],
) -> bool {
    let (Some(chal), Some(proof), Some(blob)) = (
        challenge8(challenge),
        response.get(..16),
        response.get(16..),
    ) else {
        return false;
    };
    let user = c.username.as_deref().unwrap_or_default();
    let domain = c.domain.as_deref().unwrap_or_default();
    let nt = nt_hash(password);
    let mut candidates = vec![domain.to_owned(), domain.to_uppercase(), String::new()];
    candidates.dedup();
    candidates
        .iter()
        .any(|d| ct_eq(&hmac_md5(&ntowf_v2(&nt, user, d), &[&chal, blob]), proof))
}

/// MS-NLMP NTLMv1 (with or without extended session security): the response is the LM
/// response followed by the 24-byte NT response, `DESL(NT hash, challenge)` where the
/// challenge is the server's or, with ESS, `MD5(server ‖ client challenge)[..8]`.
fn verify_ntlmv1(
    password: &str,
    _c: &CapturedCredential,
    challenge: &[u8],
    response: &[u8],
) -> bool {
    let Some(chal) = challenge8(challenge) else {
        return false;
    };
    let Some(split) = response.len().checked_sub(24) else {
        return false;
    };
    let (lm, ntr) = response.split_at(split);
    let nt = nt_hash(password);
    if ct_eq(&desl(&nt, &chal), ntr) {
        return true;
    }
    match lm.get(..8) {
        Some(client) => {
            let h = md5(&[&chal, client]);
            let mut ess = [0u8; 8];
            ess.copy_from_slice(h.get(..8).unwrap_or(&[0u8; 8]));
            ct_eq(&desl(&nt, &ess), ntr)
        }
        None => false,
    }
}

/// LM only: `DESL(LM hash, challenge)`.
fn verify_lm(password: &str, _c: &CapturedCredential, challenge: &[u8], response: &[u8]) -> bool {
    challenge8(challenge).is_some_and(|chal| ct_eq(&desl(&lm_hash(password), &chal), response))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn persona() -> Persona {
        Persona::from_yaml_str(
            r#"
persona: gw
host: { hostname: gw }
os: { family: other, name: Demo, version: "1" }
timezone: UTC
install_date: 2025-01-01T00:00:00Z
last_boot: 2026-01-01T00:00:00Z
accounts:
  - { username: admin, password: "correct-horse", role: administrator, honey: true, services: [http, imap, pop3] }
  - { username: svc, password: "x", role: service, services: ["*"], disabled: true }
  - { username: Bob, domain: CORP, password: "Passw0rd!", role: user, services: [smb] }
"#,
        )
        .expect("persona")
    }

    #[test]
    fn redaction_removes_every_password_wherever_it_appears() {
        let a = HoneyAuth::from_persona(&persona());
        assert_eq!(a.redact("SELECT 1"), None);
        assert_eq!(
            a.redact("ALTER USER admin PASSWORD 'correct-horse';")
                .as_deref(),
            Some("ALTER USER admin PASSWORD '[redacted]';")
        );
        // As a substring, several times, for several accounts, disabled ones included.
        assert_eq!(
            a.redact("--correct-horse-- Passw0rd!Passw0rd! correct-horse")
                .as_deref(),
            Some("--[redacted]-- [redacted][redacted] [redacted]")
        );
        // The disabled account's one-character password goes too.
        assert_eq!(a.redact("box").as_deref(), Some("bo[redacted]"));
        // Bytes and non-UTF-8 surroundings.
        assert_eq!(
            a.redact_bytes(b"\xffcorrect-horse\x00").as_deref(),
            Some(&b"\xff[redacted]\x00"[..])
        );
        assert!(a.contains_password(b"--password=Passw0rd!"));
        assert!(!a.contains_password(b"passw0rd!"));
        let mut v = serde_json::json!({"argv": ["mysql", "-pcorrect-horse"], "correct-horse": 1});
        assert!(a.redact_json(&mut v));
        assert_eq!(
            v,
            serde_json::json!({"argv": ["mysql", "-p[redacted]"], "[redacted]": 1})
        );
        assert!(!format!("{a:?}").contains("correct-horse"));
        assert_eq!(HoneyAuth::default().redact("correct-horse"), None);
    }

    #[test]
    fn overlapping_and_self_overlapping_passwords_are_merged() {
        let p = Persona::from_yaml_str(
            r#"
persona: gw
host: { hostname: gw }
os: { family: other, name: Demo, version: "1" }
timezone: UTC
install_date: 2025-01-01T00:00:00Z
last_boot: 2026-01-01T00:00:00Z
accounts:
  - { username: a, password: "abab", role: user, services: ["*"] }
  - { username: b, password: "babc", role: user, services: ["*"] }
"#,
        )
        .expect("persona");
        let a = HoneyAuth::from_persona(&p);
        assert_eq!(a.redact("xababababcx").as_deref(), Some("x[redacted]x"));
        assert_eq!(a.redact("aba").as_deref(), None);
    }

    proptest::proptest! {
        #[test]
        fn redaction_never_panics_and_leaves_no_password(
            text in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..2048),
            insert in proptest::prelude::any::<bool>(),
        ) {
            let a = HoneyAuth::from_persona(&persona());
            let mut text = text;
            if insert {
                let at = text.len() / 2;
                text.splice(at..at, b"Passw0rd!".iter().copied());
            }
            let out = a.redact_bytes(&text).unwrap_or_else(|| text.clone());
            proptest::prop_assert!(!a.contains_password(&out));
            for pw in [&b"correct-horse"[..], b"Passw0rd!", b"x"] {
                proptest::prop_assert!(!out.windows(pw.len()).any(|w| w == pw));
            }
            let s = String::from_utf8_lossy(&text).into_owned();
            let r = a.redacted(&s);
            proptest::prop_assert!(!r.contains("Passw0rd!") && !r.contains("correct-horse"));
        }
    }

    fn cred(user: &str, pw: &str) -> CapturedCredential {
        CapturedCredential {
            mechanism: "basic".into(),
            username: Some(user.into()),
            domain: None,
            workstation: None,
            secret: CapturedSecret::Plaintext {
                password: pw.into(),
            },
        }
    }

    fn cr(
        user: &str,
        domain: Option<&str>,
        scheme: &str,
        challenge: &[u8],
        response: &[u8],
    ) -> CapturedCredential {
        CapturedCredential {
            mechanism: scheme.into(),
            username: Some(user.into()),
            domain: domain.map(Into::into),
            workstation: None,
            secret: CapturedSecret::ChallengeResponse {
                scheme: scheme.into(),
                challenge: challenge.to_vec(),
                response: response.to_vec(),
                crackable: None,
            },
        }
    }

    #[test]
    fn accepts_only_the_honey_password_for_the_listed_service() {
        let a = HoneyAuth::from_persona(&persona());
        assert!(matches!(
            a.decide("http", &cred("ADMIN", "correct-horse")),
            AuthDecision::Accept { .. }
        ));
        assert_eq!(
            a.decide("http", &cred("admin", "nope")),
            AuthDecision::Reject
        );
        assert_eq!(
            a.decide("ssh", &cred("admin", "correct-horse")),
            AuthDecision::Reject
        );
        assert_eq!(a.decide("http", &cred("svc", "x")), AuthDecision::Reject);
        assert!(a.is_honey("admin"));
        assert!(a.has_password("http", "admin", None));
        assert!(!a.has_password("ssh", "admin", None));
        assert_eq!(
            a.known_password("http", "admin", None).as_deref(),
            Some("correct-horse")
        );
    }

    #[test]
    fn debug_never_shows_a_password() {
        let a = HoneyAuth::from_persona(&persona());
        let shown = format!("{a:?}");
        assert!(shown.contains("admin"));
        assert!(
            !shown.contains("correct-horse") && !shown.contains("Passw0rd!"),
            "{shown}"
        );
    }

    #[test]
    fn cram_md5_is_verified_natively() {
        // RFC 2195 §2 example: tim / tanstaaftanstaaf.
        let challenge = b"<1896.697170952@postoffice.reston.mci.net>";
        let digest = b"b913a602c7eda7a495b4e6e7334d3890";
        let p = Persona::from_yaml_str(
            r#"
persona: gw
host: { hostname: gw }
os: { family: other, name: Demo, version: "1" }
timezone: UTC
install_date: 2025-01-01T00:00:00Z
last_boot: 2026-01-01T00:00:00Z
accounts:
  - { username: tim, password: "tanstaaftanstaaf", role: user, services: [imap] }
"#,
        )
        .expect("persona");
        let a = HoneyAuth::from_persona(&p);
        assert!(matches!(
            a.decide("imap", &cr("tim", None, "cram-md5", challenge, digest)),
            AuthDecision::Accept { .. }
        ));
        let upper = digest.to_ascii_uppercase();
        assert!(matches!(
            a.decide("imap", &cr("tim", None, "CRAM-MD5", challenge, &upper)),
            AuthDecision::Accept { .. }
        ));
        let mut wrong = digest.to_vec();
        wrong[0] = b'c';
        assert_eq!(
            a.decide("imap", &cr("tim", None, "cram-md5", challenge, &wrong)),
            AuthDecision::Reject
        );
    }

    #[test]
    fn apop_is_verified_natively() {
        // RFC 1939 §7 example: mrose / tanstaaf.
        let ts = b"<1896.697170952@dbc.mtview.ca.us>";
        let digest = b"c4c9334bac560ecc979e58001b3e22fb";
        let p = Persona::from_yaml_str(
            r#"
persona: gw
host: { hostname: gw }
os: { family: other, name: Demo, version: "1" }
timezone: UTC
install_date: 2025-01-01T00:00:00Z
last_boot: 2026-01-01T00:00:00Z
accounts:
  - { username: mrose, password: "tanstaaf", role: user, services: [pop3] }
"#,
        )
        .expect("persona");
        let a = HoneyAuth::from_persona(&p);
        assert!(matches!(
            a.decide("pop3", &cr("mrose", None, "apop", ts, digest)),
            AuthDecision::Accept { .. }
        ));
        assert_eq!(
            a.decide("pop3", &cr("mrose", None, "apop", b"<other@host>", digest)),
            AuthDecision::Reject
        );
    }

    #[test]
    fn ntlm_responses_are_verified_natively() {
        let a = HoneyAuth::from_persona(&persona());
        let chal = [1u8, 2, 3, 4, 5, 6, 7, 8];
        // NTLMv2: proof over a blob, domain as the client sent it (lower case).
        let blob = b"\x01\x01\0\0\0\0\0\0blob-bytes-of-the-client";
        let key = ntowf_v2(&nt_hash("Passw0rd!"), "bob", "corp");
        let proof = hmac_md5(&key, &[&chal, blob]);
        let mut resp = proof.to_vec();
        resp.extend_from_slice(blob);
        assert!(matches!(
            a.decide("smb", &cr("bob", Some("corp"), "ntlmv2", &chal, &resp)),
            AuthDecision::Accept { .. }
        ));
        resp[0] ^= 1;
        assert_eq!(
            a.decide("smb", &cr("bob", Some("corp"), "ntlmv2", &chal, &resp)),
            AuthDecision::Reject
        );
        // NTLMv1 and with ESS.
        let nt = desl(&nt_hash("Passw0rd!"), &chal);
        let mut v1 = vec![0u8; 24];
        v1.extend_from_slice(&nt);
        assert!(matches!(
            a.decide("smb", &cr("bob", None, "ntlmv1", &chal, &v1)),
            AuthDecision::Accept { .. }
        ));
        let client = [9u8; 8];
        let h = md5(&[&chal, &client]);
        let mut ess_chal = [0u8; 8];
        ess_chal.copy_from_slice(&h[..8]);
        let mut ess = client.to_vec();
        ess.extend_from_slice(&[0u8; 16]);
        ess.extend_from_slice(&desl(&nt_hash("Passw0rd!"), &ess_chal));
        assert!(matches!(
            a.decide("smb", &cr("bob", None, "ntlmv1-ess", &chal, &ess)),
            AuthDecision::Accept { .. }
        ));
        // LM.
        let lm = desl(&lm_hash("Passw0rd!"), &chal);
        assert!(matches!(
            a.decide("smb", &cr("bob", None, "lm", &chal, &lm)),
            AuthDecision::Accept { .. }
        ));
        assert_eq!(
            a.decide("smb", &cr("bob", None, "lm", &chal[..7], &lm)),
            AuthDecision::Reject
        );
    }

    #[test]
    fn engines_register_their_own_schemes() {
        let a = HoneyAuth::from_persona(&persona());
        let c = cr(
            "admin",
            None,
            "demo-scheme",
            b"nonce",
            b"correct-horse:nonce",
        );
        assert_eq!(a.decide("http", &c), AuthDecision::Reject, "unknown scheme");
        let a = a.with_verifier(
            "Demo-Scheme",
            Arc::new(|pw: &str, _c: &CapturedCredential, ch: &[u8], r: &[u8]| {
                let mut want = pw.as_bytes().to_vec();
                want.push(b':');
                want.extend_from_slice(ch);
                want == r
            }),
        );
        assert!(a.verifies("demo-scheme"));
        assert!(matches!(a.decide("http", &c), AuthDecision::Accept { .. }));
    }

    proptest::proptest! {
        #[test]
        fn verifiers_never_panic(
            scheme in proptest::sample::select(vec!["cram-md5", "apop", "ntlmv2", "ntlmv1", "ntlmv1-ess", "lm", "other"]),
            challenge in proptest::collection::vec(proptest::num::u8::ANY, 0..64),
            response in proptest::collection::vec(proptest::num::u8::ANY, 0..128),
        ) {
            let a = HoneyAuth::from_persona(&persona());
            for (svc, user) in [("http", "admin"), ("smb", "bob")] {
                let d = a.decide(svc, &cr(user, Some("corp"), scheme, &challenge, &response));
                proptest::prop_assert_eq!(d, AuthDecision::Reject);
            }
        }
    }
}
