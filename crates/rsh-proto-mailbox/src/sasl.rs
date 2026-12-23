//! SASL mechanisms shared by IMAP AUTHENTICATE and POP3 AUTH. The engines provide the
//! continuation channel; this module captures the credential and asks the policy. Multi-leg
//! mechanisms are delegated to [`rsh_base::TokenExchange`] and never parsed here.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use md5::{Digest, Md5};
use rsh_base::{AuthDecision, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo, TokenStep};

use crate::events::AnomalyKind;
use crate::handler::MailboxHandler;
use crate::persona::{FinalToken, MechanismKind, ScramHash};

/// What the client answered to a continuation.
pub(crate) enum Step {
    /// Decoded response bytes.
    Data(Vec<u8>),
    /// The client cancelled with `*`.
    Cancel,
    /// The response was not base64.
    BadBase64,
    /// The connection ended (the host recorded why).
    Stop,
}

/// The engine side of an exchange.
pub(crate) trait SaslHost: Send {
    /// Sends a continuation carrying `data` in base64 (or the persona's empty continuation
    /// text when `None`) and reads the client's answer.
    fn exchange<'a>(&'a mut self, data: Option<&'a [u8]>) -> BoxFuture<'a, Step>;
    /// Records an anomaly, with the response it is about.
    fn sasl_anomaly(&mut self, kind: AnomalyKind, detail: String, raw: Option<&[u8]>);
    /// Whether the client can still be answered. When not, a credential is recorded without
    /// asking the policy.
    fn answering(&self) -> bool;
}

/// Mechanisms whose client speaks without anything from the server: their responses can be
/// read from a client that is gone.
pub(crate) fn client_speaks_first(kind: &MechanismKind) -> bool {
    matches!(
        kind,
        MechanismKind::Plain
            | MechanismKind::Login
            | MechanismKind::Xoauth2
            | MechanismKind::Oauthbearer
    )
}

/// Persona-derived parameters of one exchange.
pub(crate) struct SaslParams<'a> {
    pub kind: &'a MechanismKind,
    /// Upper-case mechanism name.
    pub name: &'a str,
    /// Decoded initial response.
    pub initial: Option<Vec<u8>>,
    /// Rendered CRAM-MD5 challenge.
    pub cram_challenge: Option<Vec<u8>>,
    pub login_username_prompt: Vec<u8>,
    pub login_password_prompt: Vec<u8>,
    /// Rendered OAuth failure JSON.
    pub oauth_failure: Option<Vec<u8>>,
    pub final_token: FinalToken,
    pub max_legs: u32,
    pub service: &'a str,
    /// Random bytes for the SCRAM server nonce (from the engine's `Env`); empty for other
    /// mechanisms.
    pub scram_random: Vec<u8>,
}

/// Random bytes a SCRAM server nonce is made of (64 base64 characters at most).
pub(crate) const SCRAM_RANDOM: usize = 48;

/// How an exchange ended. Short-lived return value, so the size difference between variants
/// does not matter.
#[allow(clippy::large_enum_variant)]
pub(crate) enum SaslOutcome {
    /// A credential was captured and decided. The connection may have ended since (the host
    /// knows).
    Done {
        credential: CapturedCredential,
        authzid: Option<String>,
        decision: AuthDecision,
    },
    /// The client cancelled.
    Cancelled { username: Option<String> },
    /// A response was not base64.
    BadBase64,
    /// The exchange failed without a credential (malformed payload, token failure).
    Failed,
    /// The mechanism cannot be served (no token-exchange factory).
    Unsupported,
    /// The connection ended before a credential was complete.
    Stopped { username: Option<String> },
}

/// Decodes a base64 SASL line. `=` is the explicit empty response.
pub(crate) fn decode_b64(s: &[u8]) -> Result<Vec<u8>, ()> {
    let s = trim_ws(s);
    if s == b"=" {
        return Ok(Vec::new());
    }
    STANDARD.decode(s).map_err(|_| ())
}

/// Encodes bytes for a continuation.
pub(crate) fn encode_b64(b: &[u8]) -> String {
    STANDARD.encode(b)
}

pub(crate) fn trim_ws(s: &[u8]) -> &[u8] {
    let a = s
        .iter()
        .position(|b| *b != b' ' && *b != b'\t')
        .unwrap_or(s.len());
    let e = s
        .iter()
        .rposition(|b| *b != b' ' && *b != b'\t')
        .map_or(a, |p| p + 1);
    s.get(a..e).unwrap_or(&[])
}

/// A password as captured: text when it is UTF-8, bytes otherwise.
pub(crate) fn secret_from_bytes(b: Vec<u8>) -> CapturedSecret {
    match String::from_utf8(b) {
        Ok(password) => CapturedSecret::Plaintext { password },
        Err(e) => CapturedSecret::PlaintextBytes {
            password: e.into_bytes(),
        },
    }
}

/// Lossy text of a user-name field.
pub(crate) fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// The user and the secret in a SASL response that is not acted on (mechanism not offered,
/// wrong state), for the mechanisms that send the secret itself.
pub(crate) fn carried_credential(mech: &str, response: &[u8]) -> Option<CapturedCredential> {
    let (username, secret) = match mech {
        "PLAIN" => {
            let mut parts = response.split(|&b| b == 0).skip(1);
            let (Some(user), Some(password), None) = (parts.next(), parts.next(), parts.next())
            else {
                return None;
            };
            (Some(text(user)), secret_from_bytes(password.to_vec()))
        }
        "XOAUTH2" | "OAUTHBEARER" => {
            let (user, password) = if mech == "XOAUTH2" {
                parse_xoauth2(response)
            } else {
                parse_oauthbearer(response)
            }?;
            (user, CapturedSecret::Plaintext { password })
        }
        _ => return None,
    };
    Some(CapturedCredential {
        mechanism: mech.to_ascii_lowercase(),
        username,
        domain: None,
        workstation: None,
        secret,
    })
}

/// Hex HMAC-MD5 of `challenge` keyed with `password` (RFC 2195).
pub(crate) fn cram_md5_digest(password: &[u8], challenge: &[u8]) -> Option<String> {
    let mut mac = <Hmac<Md5> as KeyInit>::new_from_slice(password).ok()?;
    mac.update(challenge);
    Some(hex::encode(mac.finalize().into_bytes()))
}

/// Hex MD5 of `timestamp || password` (APOP, RFC 1939).
pub(crate) fn apop_digest(timestamp: &[u8], password: &[u8]) -> String {
    let mut h = Md5::new();
    h.update(timestamp);
    h.update(password);
    hex::encode(h.finalize())
}

/// Asks the policy, unless the client can no longer be answered.
async fn decide(
    answering: bool,
    handler: &Arc<dyn MailboxHandler>,
    conn: &ConnInfo,
    service: &str,
    cred: &CapturedCredential,
) -> AuthDecision {
    if !answering {
        return AuthDecision::Reject;
    }
    handler.auth_policy().check(conn, service, cred).await
}

/// Runs one exchange.
pub(crate) async fn run<H: SaslHost>(
    host: &mut H,
    handler: Arc<dyn MailboxHandler>,
    conn: &ConnInfo,
    p: SaslParams<'_>,
) -> SaslOutcome {
    macro_rules! ask {
        ($data:expr, $user:expr) => {
            match host.exchange($data).await {
                Step::Data(d) => d,
                Step::Cancel => return SaslOutcome::Cancelled { username: $user },
                Step::BadBase64 => return SaslOutcome::BadBase64,
                Step::Stop => return SaslOutcome::Stopped { username: $user },
            }
        };
    }
    let service = p.service;
    match p.kind {
        MechanismKind::Plain => {
            let resp = match p.initial {
                Some(d) => d,
                None => ask!(None, None),
            };
            let mut parts = resp.split(|&b| b == 0);
            let (Some(authzid), Some(authcid), Some(password), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                host.sasl_anomaly(
                    AnomalyKind::MalformedSasl,
                    "PLAIN response without exactly three fields".into(),
                    Some(&resp),
                );
                return SaslOutcome::Failed;
            };
            let credential = CapturedCredential {
                mechanism: "plain".into(),
                username: Some(text(authcid)),
                domain: None,
                workstation: None,
                secret: secret_from_bytes(password.to_vec()),
            };
            let decision = decide(host.answering(), &handler, conn, service, &credential).await;
            SaslOutcome::Done {
                credential,
                authzid: (!authzid.is_empty()).then(|| text(authzid)),
                decision,
            }
        }
        MechanismKind::Login => {
            let user = match p.initial {
                Some(d) => d,
                None => ask!(Some(&p.login_username_prompt), None),
            };
            let username = text(&user);
            let password = ask!(Some(&p.login_password_prompt), Some(username.clone()));
            let credential = CapturedCredential {
                mechanism: "login".into(),
                username: Some(username),
                domain: None,
                workstation: None,
                secret: secret_from_bytes(password),
            };
            let decision = decide(host.answering(), &handler, conn, service, &credential).await;
            SaslOutcome::Done {
                credential,
                authzid: None,
                decision,
            }
        }
        MechanismKind::CramMd5 => {
            let Some(challenge) = p.cram_challenge else {
                return SaslOutcome::Unsupported;
            };
            if p.initial.is_some() {
                host.sasl_anomaly(
                    AnomalyKind::MalformedSasl,
                    "CRAM-MD5 with an initial response".into(),
                    p.initial.as_deref(),
                );
            }
            let resp = ask!(Some(&challenge), None);
            let (user, digest) = match resp.iter().rposition(|&b| b == b' ') {
                Some(i) => (
                    resp.get(..i).unwrap_or(&[]).to_vec(),
                    resp.get(i + 1..).unwrap_or(&[]).to_vec(),
                ),
                None => (resp.clone(), Vec::new()),
            };
            if digest.is_empty() {
                host.sasl_anomaly(
                    AnomalyKind::MalformedSasl,
                    "CRAM-MD5 response without a digest".into(),
                    Some(&resp),
                );
            }
            let username = text(&user);
            let credential = CapturedCredential {
                mechanism: "cram-md5".into(),
                username: Some(username.clone()),
                domain: None,
                workstation: None,
                secret: CapturedSecret::ChallengeResponse {
                    scheme: "cram-md5".into(),
                    challenge: challenge.clone(),
                    response: digest.clone(),
                    // hashcat mode 16400.
                    crackable: Some(format!(
                        "$cram_md5${}${}",
                        encode_b64(&challenge),
                        encode_b64(&resp)
                    )),
                },
            };
            let mut decision = decide(host.answering(), &handler, conn, service, &credential).await;
            if matches!(decision, AuthDecision::Accept { .. }) {
                let verified = handler
                    .auth_policy()
                    .known_password(service, &username, None)
                    .and_then(|pw| cram_md5_digest(pw.as_bytes(), &challenge))
                    .is_some_and(|e| e.as_bytes().eq_ignore_ascii_case(&digest));
                if !verified {
                    decision = AuthDecision::Reject;
                }
            }
            SaslOutcome::Done {
                credential,
                authzid: None,
                decision,
            }
        }
        MechanismKind::Xoauth2 | MechanismKind::Oauthbearer => {
            let xo = matches!(p.kind, MechanismKind::Xoauth2);
            let resp = match p.initial {
                Some(d) => d,
                None => ask!(None, None),
            };
            let Some((user, token)) = (if xo {
                parse_xoauth2(&resp)
            } else {
                parse_oauthbearer(&resp)
            }) else {
                host.sasl_anomaly(
                    AnomalyKind::MalformedSasl,
                    format!("{} payload without a bearer token", p.name),
                    Some(&resp),
                );
                return SaslOutcome::Failed;
            };
            let credential = CapturedCredential {
                mechanism: if xo { "xoauth2" } else { "oauthbearer" }.into(),
                username: user,
                domain: None,
                workstation: None,
                secret: CapturedSecret::Plaintext { password: token },
            };
            let decision = decide(host.answering(), &handler, conn, service, &credential).await;
            if decision == AuthDecision::Reject
                && host.answering()
                && let Some(err) = &p.oauth_failure
            {
                // The client acknowledges the error with an empty response, or hangs up: the
                // credential counts either way.
                let _ = host.exchange(Some(err)).await;
            }
            SaslOutcome::Done {
                credential,
                authzid: None,
                decision,
            }
        }
        MechanismKind::Scram {
            hash,
            iterations,
            salt_key,
            salt_len,
            nonce_len,
        } => {
            let first = match p.initial {
                Some(d) => d,
                None => ask!(None, None),
            };
            let Some(cf) = parse_client_first(&first) else {
                host.sasl_anomaly(
                    AnomalyKind::MalformedSasl,
                    format!("{} client-first message does not parse", p.name),
                    Some(&first),
                );
                return SaslOutcome::Failed;
            };
            if cf.channel_binding {
                host.sasl_anomaly(
                    AnomalyKind::MalformedSasl,
                    format!("{} client asked for channel binding", p.name),
                    Some(&first),
                );
                return SaslOutcome::Failed;
            }
            let salt = scram_salt(salt_key, &cf.username, *salt_len);
            let mut nonce = encode_b64(&p.scram_random);
            nonce.truncate(*nonce_len);
            let full_nonce = format!("{}{nonce}", cf.client_nonce);
            let server_first = format!("r={full_nonce},s={},i={iterations}", encode_b64(&salt));
            let username = cf.username.clone();
            let last = ask!(Some(server_first.as_bytes()), Some(username.clone()));
            let mut sane = true;
            let final_parts = parse_client_final(&last);
            match &final_parts {
                None => {
                    host.sasl_anomaly(
                        AnomalyKind::MalformedSasl,
                        format!("{} client-final message does not parse", p.name),
                        Some(&last),
                    );
                    sane = false;
                }
                Some(f) => {
                    if f.nonce != full_nonce.as_bytes() || f.channel != cf.gs2_header {
                        host.sasl_anomaly(
                            AnomalyKind::MalformedSasl,
                            format!(
                                "{} client-final with a foreign nonce or channel data",
                                p.name
                            ),
                            Some(&last),
                        );
                        sane = false;
                    }
                }
            }
            // The AuthMessage prefix the proof signs, then the client's final message.
            let mut challenge = cf.bare.clone();
            challenge.push(b',');
            challenge.extend_from_slice(server_first.as_bytes());
            let credential = CapturedCredential {
                mechanism: hash.mechanism().into(),
                username: Some(username.clone()),
                domain: None,
                workstation: None,
                secret: CapturedSecret::ChallengeResponse {
                    scheme: hash.mechanism().into(),
                    challenge: challenge.clone(),
                    response: last.clone(),
                    crackable: None,
                },
            };
            let mut decision = decide(host.answering(), &handler, conn, service, &credential).await;
            if matches!(decision, AuthDecision::Accept { .. }) {
                let signature = match (&final_parts, sane) {
                    (Some(f), true) => handler
                        .auth_policy()
                        .known_password(service, &username, None)
                        .and_then(|pw| {
                            let mut auth = challenge.clone();
                            auth.push(b',');
                            auth.extend_from_slice(&f.without_proof);
                            scram_verify(*hash, pw.as_bytes(), &salt, *iterations, &auth, &f.proof)
                        }),
                    _ => None,
                };
                match signature {
                    None => decision = AuthDecision::Reject,
                    Some(sig) => {
                        let server_final = format!("v={}", encode_b64(&sig));
                        match host.exchange(Some(server_final.as_bytes())).await {
                            Step::Data(_) => {}
                            Step::Cancel | Step::BadBase64 | Step::Stop => {
                                decision = AuthDecision::Reject;
                            }
                        }
                    }
                }
            }
            SaslOutcome::Done {
                credential,
                authzid: cf.authzid,
                decision,
            }
        }
        MechanismKind::TokenExchange { mechanism } => {
            let Some(factory) = handler.token_exchange() else {
                return SaslOutcome::Unsupported;
            };
            let mut exchange = factory.start(mechanism.clone(), service, conn);
            let mut input = match p.initial {
                Some(d) => d,
                None => ask!(None, None),
            };
            for _ in 0..p.max_legs {
                match exchange.step(&input) {
                    TokenStep::Continue(token) => {
                        input = ask!(Some(&token), None);
                    }
                    TokenStep::Complete {
                        output,
                        credential,
                        decision,
                        ..
                    } => {
                        let accepted = matches!(decision, AuthDecision::Accept { .. });
                        if accepted
                            && p.final_token == FinalToken::Challenge
                            && let Some(out) = output.filter(|o| !o.is_empty())
                        {
                            match host.exchange(Some(&out)).await {
                                Step::Data(_) => {}
                                Step::Cancel | Step::BadBase64 | Step::Stop => {
                                    return SaslOutcome::Done {
                                        credential,
                                        authzid: None,
                                        decision: AuthDecision::Reject,
                                    };
                                }
                            }
                        }
                        return SaslOutcome::Done {
                            credential,
                            authzid: None,
                            decision,
                        };
                    }
                    TokenStep::Failed { reason, .. } => {
                        host.sasl_anomaly(AnomalyKind::TokenExchangeFailed, reason, Some(&input));
                        return SaslOutcome::Failed;
                    }
                }
            }
            host.sasl_anomaly(
                AnomalyKind::TokenExchangeFailed,
                "too many exchange legs".into(),
                None,
            );
            SaslOutcome::Failed
        }
    }
}

/// A parsed SCRAM client-first message.
struct ClientFirst {
    /// `n,,` / `y,,` / `p=…,` with the authzid field, as sent.
    gs2_header: Vec<u8>,
    channel_binding: bool,
    authzid: Option<String>,
    username: String,
    client_nonce: String,
    /// `n=…,r=…[,…]`.
    bare: Vec<u8>,
}

/// Decodes a SCRAM `saslname` (`=2C` is `,`, `=3D` is `=`).
fn saslname(v: &[u8]) -> Option<String> {
    let mut out = Vec::with_capacity(v.len());
    let mut i = 0usize;
    while let Some(&b) = v.get(i) {
        if b == b'=' {
            match v.get(i + 1..i + 3) {
                Some(b"2C") => out.push(b','),
                Some(b"3D") => out.push(b'='),
                _ => return None,
            }
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

fn parse_client_first(m: &[u8]) -> Option<ClientFirst> {
    let mut fields = m.splitn(3, |&b| b == b',');
    let flag = fields.next()?;
    let authz = fields.next()?;
    let bare = fields.next()?;
    let channel_binding = match flag {
        b"n" | b"y" => false,
        f if f.starts_with(b"p=") => true,
        _ => return None,
    };
    let authzid = match authz {
        b"" => None,
        a => Some(saslname(a.strip_prefix(b"a=")?)?),
    };
    let header_len = flag.len().saturating_add(authz.len()).saturating_add(2);
    let gs2_header = m.get(..header_len)?.to_vec();
    let mut attrs = bare.split(|&b| b == b',');
    let user = attrs.next()?.strip_prefix(b"n=")?;
    let nonce = attrs.next()?.strip_prefix(b"r=")?;
    if nonce.is_empty()
        || !nonce
            .iter()
            .all(|&b| (0x21..=0x7e).contains(&b) && b != b',')
    {
        return None;
    }
    Some(ClientFirst {
        gs2_header,
        channel_binding,
        authzid,
        username: saslname(user)?,
        client_nonce: String::from_utf8_lossy(nonce).into_owned(),
        bare: bare.to_vec(),
    })
}

/// A parsed SCRAM client-final message.
struct ClientFinal {
    /// Decoded `c=`.
    channel: Vec<u8>,
    nonce: Vec<u8>,
    /// Everything before `,p=`.
    without_proof: Vec<u8>,
    proof: Vec<u8>,
}

fn parse_client_final(m: &[u8]) -> Option<ClientFinal> {
    let at = m.windows(3).rposition(|w| w == b",p=")?;
    let without_proof = m.get(..at)?;
    let proof = STANDARD.decode(m.get(at + 3..)?).ok()?;
    let mut attrs = without_proof.split(|&b| b == b',');
    let channel = STANDARD.decode(attrs.next()?.strip_prefix(b"c=")?).ok()?;
    let nonce = attrs.next()?.strip_prefix(b"r=")?.to_vec();
    Some(ClientFinal {
        channel,
        nonce,
        without_proof: without_proof.to_vec(),
        proof,
    })
}

/// A user's salt: the first `len` bytes of HMAC-SHA-256(`key`, user name).
fn scram_salt(key: &str, username: &str, len: usize) -> Vec<u8> {
    let mut salt = scram_hmac(ScramHash::Sha256, key.as_bytes(), username.as_bytes());
    salt.truncate(len);
    salt
}

fn scram_hmac(h: ScramHash, key: &[u8], data: &[u8]) -> Vec<u8> {
    macro_rules! mac {
        ($d:ty) => {
            match <Hmac<$d> as KeyInit>::new_from_slice(key) {
                Ok(mut m) => {
                    m.update(data);
                    m.finalize().into_bytes().to_vec()
                }
                Err(_) => Vec::new(),
            }
        };
    }
    match h {
        ScramHash::Sha1 => mac!(sha1::Sha1),
        ScramHash::Sha256 => mac!(sha2::Sha256),
        ScramHash::Sha512 => mac!(sha2::Sha512),
    }
}

fn scram_hash(h: ScramHash, data: &[u8]) -> Vec<u8> {
    match h {
        ScramHash::Sha1 => <sha1::Sha1 as sha2::Digest>::digest(data).to_vec(),
        ScramHash::Sha256 => <sha2::Sha256 as sha2::Digest>::digest(data).to_vec(),
        ScramHash::Sha512 => <sha2::Sha512 as sha2::Digest>::digest(data).to_vec(),
    }
}

/// PBKDF2 with one output block (RFC 5802 `Hi`).
fn scram_hi(h: ScramHash, password: &[u8], salt: &[u8], iterations: u32) -> Vec<u8> {
    let mut block = salt.to_vec();
    block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = scram_hmac(h, password, &block);
    let mut out = u.clone();
    for _ in 1..iterations {
        u = scram_hmac(h, password, &u);
        for (o, x) in out.iter_mut().zip(&u) {
            *o ^= x;
        }
    }
    out
}

/// Checks a SCRAM client proof; returns the server signature when it verifies.
fn scram_verify(
    h: ScramHash,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    auth_message: &[u8],
    proof: &[u8],
) -> Option<Vec<u8>> {
    let salted = scram_hi(h, password, salt, iterations);
    let client_key = scram_hmac(h, &salted, b"Client Key");
    let stored_key = scram_hash(h, &client_key);
    let client_signature = scram_hmac(h, &stored_key, auth_message);
    if proof.len() != client_key.len() || client_signature.len() != client_key.len() {
        return None;
    }
    let expected: Vec<u8> = client_key
        .iter()
        .zip(&client_signature)
        .map(|(k, s)| k ^ s)
        .collect();
    if expected != proof {
        return None;
    }
    let server_key = scram_hmac(h, &salted, b"Server Key");
    Some(scram_hmac(h, &server_key, auth_message))
}

/// `user=<u>^Aauth=Bearer <token>^A^A`.
fn parse_xoauth2(b: &[u8]) -> Option<(Option<String>, String)> {
    let mut user = None;
    let mut token = None;
    for f in b.split(|&x| x == 1) {
        if let Some(u) = f.strip_prefix(b"user=") {
            user = Some(text(u));
        } else if let Some(a) = f.strip_prefix(b"auth=") {
            token = Some(bearer(a)?);
        }
    }
    Some((user, token?))
}

/// `n,a=<u>,^Ahost=…^Aauth=Bearer <token>^A^A` (RFC 7628).
fn parse_oauthbearer(b: &[u8]) -> Option<(Option<String>, String)> {
    let mut fields = b.split(|&x| x == 1);
    let gs2 = fields.next()?;
    let user = gs2
        .split(|&x| x == b',')
        .find_map(|f| f.strip_prefix(b"a="))
        .map(text);
    let token = fields.find_map(|f| f.strip_prefix(b"auth=").and_then(bearer))?;
    Some((user, token))
}

fn bearer(a: &[u8]) -> Option<String> {
    let a = trim_ws(a);
    let t = if a.len() > 7 && a.get(..7)?.eq_ignore_ascii_case(b"Bearer ") {
        a.get(7..)?
    } else {
        a
    };
    if t.is_empty() { None } else { Some(text(t)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc2195_example() {
        let challenge = b"<1896.697170952@postoffice.reston.mci.net>";
        let d = cram_md5_digest(b"tanstaaftanstaaf", challenge).unwrap();
        assert_eq!(d, "b913a602c7eda7a495b4e6e7334d3890");
    }

    #[test]
    fn rfc1939_apop_example() {
        assert_eq!(
            apop_digest(b"<1896.697170952@dbc.mtview.ca.us>", b"tanstaaf"),
            "c4c9334bac560ecc979e58001b3e22fb"
        );
    }

    #[test]
    fn oauth_payloads() {
        let (u, t) =
            parse_xoauth2(b"user=bob@example.test\x01auth=Bearer ya29.tok\x01\x01").unwrap();
        assert_eq!(u.as_deref(), Some("bob@example.test"));
        assert_eq!(t, "ya29.tok");
        let (u, t) = parse_oauthbearer(
            b"n,a=bob@example.test,\x01host=x\x01port=993\x01auth=Bearer abc\x01\x01",
        )
        .unwrap();
        assert_eq!(u.as_deref(), Some("bob@example.test"));
        assert_eq!(t, "abc");
        assert!(parse_xoauth2(b"user=x\x01\x01").is_none());
    }

    #[test]
    fn b64() {
        assert_eq!(decode_b64(b"=").unwrap(), b"");
        assert!(decode_b64(b"!!").is_err());
        assert_eq!(decode_b64(b"YWJj ").unwrap(), b"abc");
    }
}
