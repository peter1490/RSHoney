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
use crate::persona::{FinalToken, MechanismKind};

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
    /// Records an anomaly.
    fn sasl_anomaly(&mut self, kind: AnomalyKind, detail: String);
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
}

/// How an exchange ended. Short-lived return value, so the size difference between variants
/// does not matter.
#[allow(clippy::large_enum_variant)]
pub(crate) enum SaslOutcome {
    /// A credential was captured and decided.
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
    /// The connection ended.
    Stopped,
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

/// Asks the policy. With `verify`, an accepted challenge–response is only accepted when it
/// verifies against the honey account's known password.
async fn decide(
    handler: &Arc<dyn MailboxHandler>,
    conn: &ConnInfo,
    service: &str,
    cred: &CapturedCredential,
) -> AuthDecision {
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
                Step::Stop => return SaslOutcome::Stopped,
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
            let decision = decide(&handler, conn, service, &credential).await;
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
            let decision = decide(&handler, conn, service, &credential).await;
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
            let mut decision = decide(&handler, conn, service, &credential).await;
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
            let decision = decide(&handler, conn, service, &credential).await;
            if decision == AuthDecision::Reject
                && let Some(err) = &p.oauth_failure
            {
                // The client acknowledges the error with an empty response.
                match host.exchange(Some(err)).await {
                    Step::Stop => return SaslOutcome::Stopped,
                    Step::Data(_) | Step::Cancel | Step::BadBase64 => {}
                }
            }
            SaslOutcome::Done {
                credential,
                authzid: None,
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
                                Step::Cancel | Step::BadBase64 => {
                                    return SaslOutcome::Done {
                                        credential,
                                        authzid: None,
                                        decision: AuthDecision::Reject,
                                    };
                                }
                                Step::Stop => return SaslOutcome::Stopped,
                            }
                        }
                        return SaslOutcome::Done {
                            credential,
                            authzid: None,
                            decision,
                        };
                    }
                    TokenStep::Failed { reason, .. } => {
                        host.sasl_anomaly(AnomalyKind::TokenExchangeFailed, reason);
                        return SaslOutcome::Failed;
                    }
                }
            }
            host.sasl_anomaly(
                AnomalyKind::TokenExchangeFailed,
                "too many exchange legs".into(),
            );
            SaslOutcome::Failed
        }
    }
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
