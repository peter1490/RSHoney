//! The authentication policy built from a persona's accounts.
//!
//! An account accepts a service when it lists it (or `*`) and is not disabled. A credential
//! is accepted when its user name (case-insensitive) and domain (when both sides give one)
//! match and its secret proves the account's password:
//!
//! * a clear-text password (or the same bytes) equal to the account's;
//! * a challenge–response whose scheme has a [`ProofVerifier`]: built in for `cram-md5`,
//!   `apop`, `ntlmv2`, `ntlmv1`, `ntlmv1-ess` and `lm`; services add the schemes of their
//!   engines with [`HoneyAuth::with_verifier`]. The verifier gets the password inside
//!   [`HoneyAuth`] and returns only a yes or no.
//!
//! Every other secret is rejected. Decisions are immediate (an in-memory table), which NTLM
//! verification requires. The clear password never leaves this module through the farm's own
//! code: services ask [`HoneyAuth::decide`], [`HoneyAuth::has_password`] or
//! [`HoneyAuth::accept_engine_verified`]. Only [`AuthPolicy::known_password`], which rsh-base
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

/// Accept/reject verdicts from the persona's account table.
#[derive(Clone)]
pub struct HoneyAuth {
    accounts: Arc<Vec<Entry>>,
    verifiers: Arc<BTreeMap<String, Arc<dyn ProofVerifier>>>,
}

impl std::fmt::Debug for HoneyAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HoneyAuth")
            .field("accounts", &self.accounts)
            .field("schemes", &self.verifiers.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl Default for HoneyAuth {
    fn default() -> Self {
        Self {
            accounts: Arc::new(Vec::new()),
            verifiers: Arc::new(builtin_verifiers()),
        }
    }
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
        Self {
            accounts: Arc::new(accounts),
            ..Self::default()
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
    m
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
