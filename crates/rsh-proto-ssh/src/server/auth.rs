//! User authentication (RFC 4252, RFC 4256): capture every attempt, decide through the
//! caller's [`rsh_base::AuthPolicy`], answer as the persona says.

use rsh_base::{AuthDecision, CapturedCredential, CapturedSecret};
use tokio::time::Duration;

use super::{Flow, Session, msg};
use crate::events::{AnomalyKind, AuthAttempt, SshEvent};
use crate::hostkey::fingerprint_sha256;
use crate::persona::{BannerTiming, DelayRange};
use crate::userkey::{self, SignatureCheck};
use crate::wire::{Reader, Writer};

/// A keyboard-interactive exchange waiting for INFO_RESPONSE.
pub(crate) struct KbdPending {
    username: String,
    service: String,
}

/// What `decide` needs beyond the credential.
struct Attempt {
    method: String,
    service: String,
    credential: CapturedCredential,
    /// Whether the persona allows success at all (method offered, algorithm accepted,
    /// signature valid…).
    persona_ok: bool,
    with_signature: Option<bool>,
    signature: Option<SignatureCheck>,
    new_password: Option<String>,
    responses: Vec<String>,
    /// Public-key query: success means PK_OK, not authentication.
    query: Option<(Vec<u8>, Vec<u8>)>,
}

fn secret_from_bytes(b: &[u8]) -> CapturedSecret {
    match std::str::from_utf8(b) {
        Ok(s) => CapturedSecret::Plaintext {
            password: s.to_owned(),
        },
        Err(_) => CapturedSecret::PlaintextBytes {
            password: b.to_vec(),
        },
    }
}

/// Sleeps for a persona-chosen random delay. A free function (taking only the chosen
/// duration) so that no borrow of the session is held across the await.
async fn delay(ms: u64) {
    if ms > 0 {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
}

impl Session {
    fn pick_delay(&self, range: DelayRange) -> u64 {
        crate::rng::uniform(self.env.as_ref(), range.min_ms, range.max_ms)
    }

    fn maybe_send_banner(&mut self, timing: BannerTiming) -> Flow {
        if self.auth.banner_sent {
            return Ok(());
        }
        let Some(banner) = self.persona.auth.banner.clone() else {
            return Ok(());
        };
        if banner.timing != timing {
            return Ok(());
        }
        self.auth.banner_sent = true;
        let mut w = Writer::message(msg::USERAUTH_BANNER);
        w.str(&banner.text).str(&banner.language);
        self.send(w.into_vec())
    }

    pub(crate) async fn on_service_request(&mut self, payload: Vec<u8>) -> Flow {
        let mut r = Reader::new(&payload);
        let _ = r.u8();
        let Ok(name) = r.string() else {
            return self
                .violation(
                    AnomalyKind::MalformedMessage,
                    |v| &v.malformed_message,
                    "SERVICE_REQUEST",
                )
                .await;
        };
        let name = name.to_vec();
        let service = String::from_utf8_lossy(&name).into_owned();
        self.emit(SshEvent::ServiceRequest {
            service: service.clone(),
        });
        if name != b"ssh-userauth" || self.auth.authenticated.is_some() {
            return self
                .violation(AnomalyKind::UnknownService, |v| &v.unknown_service, service)
                .await;
        }
        self.auth.service_accepted = true;
        let mut w = Writer::message(msg::SERVICE_ACCEPT);
        w.string(&name);
        self.send(w.into_vec())?;
        self.maybe_send_banner(BannerTiming::AfterServiceAccept)
    }

    pub(crate) async fn on_userauth_request(&mut self, payload: Vec<u8>) -> Flow {
        if self.auth.authenticated.is_some() {
            // RFC 4252 §5.1: requests after success are ignored.
            return Ok(());
        }
        if !self.auth.service_accepted {
            return self
                .violation(
                    AnomalyKind::UnexpectedMessage,
                    |v| &v.unexpected_message,
                    "USERAUTH_REQUEST before service accept",
                )
                .await;
        }
        let mut r = Reader::new(&payload);
        let _ = r.u8();
        let (Ok(user), Ok(service), Ok(method)) = (r.string(), r.string(), r.string()) else {
            return self
                .violation(
                    AnomalyKind::MalformedMessage,
                    |v| &v.malformed_message,
                    "USERAUTH_REQUEST",
                )
                .await;
        };
        let (user_raw, service_raw) = (user.to_vec(), service.to_vec());
        let username = String::from_utf8_lossy(user).into_owned();
        let service = String::from_utf8_lossy(service).into_owned();
        let method = String::from_utf8_lossy(method).into_owned();
        self.auth.last_user = Some(username.clone());
        self.auth.requests = self.auth.requests.saturating_add(1);
        self.summary.auth_attempts = self.auth.requests;
        if self.auth.requests > self.persona.limits.max_auth_requests {
            return self
                .violation(
                    AnomalyKind::ResourceLimit,
                    |v| &v.resource_limit,
                    "too many authentication requests",
                )
                .await
                .and(Err(super::Stop(crate::events::EndReason::ServerClosed {
                    reason: "too many authentication requests".into(),
                })));
        }
        self.auth.kbd_pending = None;
        match &self.auth.first {
            None => self.auth.first = Some((user_raw.clone(), service_raw.clone())),
            Some((u, s)) if *u != user_raw || *s != service_raw => {
                let reaction = self.persona.auth.on_user_change.clone();
                self.react(
                    AnomalyKind::UserChange,
                    reaction,
                    format!("user or service changed to {username}/{service}"),
                )
                .await?;
            }
            Some(_) => {}
        }
        self.maybe_send_banner(BannerTiming::BeforeFirstReply)?;
        if service != "ssh-connection" {
            let reaction = self.persona.auth.on_unknown_service.clone();
            self.react(AnomalyKind::UnknownService, reaction, service.clone())
                .await?;
        }
        let persona = std::sync::Arc::clone(&self.persona);
        let offered = |m: &str| persona.auth.methods.iter().any(|x| x == m);
        let base = |mechanism: &str, secret: CapturedSecret| CapturedCredential {
            mechanism: mechanism.to_owned(),
            username: Some(username.clone()),
            domain: None,
            workstation: None,
            secret,
        };
        let attempt = match method.as_str() {
            "none" => Attempt {
                method: method.clone(),
                service,
                credential: base("none", CapturedSecret::None),
                persona_ok: offered("none"),
                with_signature: None,
                signature: None,
                new_password: None,
                responses: Vec::new(),
                query: None,
            },
            "password" => {
                let change = r.bool().unwrap_or(false);
                let Ok(password) = r.string() else {
                    return self
                        .violation(
                            AnomalyKind::MalformedMessage,
                            |v| &v.malformed_message,
                            "password request",
                        )
                        .await;
                };
                let new_password = if change {
                    r.string()
                        .ok()
                        .map(|p| String::from_utf8_lossy(p).into_owned())
                } else {
                    None
                };
                Attempt {
                    method: method.clone(),
                    service,
                    credential: base("password", secret_from_bytes(password)),
                    persona_ok: offered("password"),
                    with_signature: None,
                    signature: None,
                    new_password,
                    responses: Vec::new(),
                    query: None,
                }
            }
            "publickey" | "publickey-hostbound-v00@openssh.com" => {
                let hostbound = method != "publickey";
                let (Ok(has_sig), Ok(alg), Ok(blob)) = (r.bool(), r.string(), r.string()) else {
                    return self
                        .violation(
                            AnomalyKind::MalformedMessage,
                            |v| &v.malformed_message,
                            "publickey request",
                        )
                        .await;
                };
                let host_blob = if hostbound { r.string().ok() } else { None };
                let sig = if has_sig { r.string().ok() } else { None };
                let alg_s = String::from_utf8_lossy(alg).into_owned();
                let accepted_algs = &persona.auth.publickey.accepted_algorithms;
                let alg_ok = if accepted_algs.is_empty() {
                    userkey::VERIFIABLE.contains(&alg_s.as_str())
                } else {
                    accepted_algs.contains(&alg_s)
                };
                let credential = base(
                    "publickey",
                    CapturedSecret::PublicKey {
                        algorithm: alg_s.clone(),
                        fingerprint_sha256: fingerprint_sha256(blob),
                        blob: blob.to_vec(),
                    },
                );
                let hostbound_ok = !hostbound
                    || host_blob.is_some_and(|hb| self.handler.host_keys().contains_blob(hb));
                if !has_sig {
                    Attempt {
                        method: method.clone(),
                        service,
                        credential,
                        persona_ok: offered("publickey") && alg_ok && hostbound_ok,
                        with_signature: Some(false),
                        signature: None,
                        new_password: None,
                        responses: Vec::new(),
                        query: Some((alg.to_vec(), blob.to_vec())),
                    }
                } else {
                    let check = match (sig, &self.session_id) {
                        (Some(sig), Some(sid)) => {
                            let mut data = Writer::new();
                            data.string(sid)
                                .u8(msg::USERAUTH_REQUEST)
                                .string(&user_raw)
                                .string(&service_raw)
                                .str(&method)
                                .bool(true)
                                .string(alg)
                                .string(blob);
                            if let Some(hb) = host_blob {
                                data.string(hb);
                            }
                            userkey::verify_signature(blob, &alg_s, sig, data.as_slice())
                        }
                        _ => SignatureCheck::Invalid,
                    };
                    Attempt {
                        method: method.clone(),
                        service,
                        credential,
                        persona_ok: offered("publickey")
                            && alg_ok
                            && hostbound_ok
                            && check == SignatureCheck::Valid,
                        with_signature: Some(true),
                        signature: Some(check),
                        new_password: None,
                        responses: Vec::new(),
                        query: None,
                    }
                }
            }
            "keyboard-interactive" if offered("keyboard-interactive") => {
                let kbd = persona.auth.keyboard_interactive.clone();
                let mut w = Writer::message(msg::USERAUTH_INFO_REQUEST);
                w.str(&kbd.name)
                    .str(&kbd.instruction)
                    .str(&kbd.language)
                    .u32(u32::try_from(kbd.prompts.len()).unwrap_or(0));
                for p in &kbd.prompts {
                    w.str(&p.text).bool(p.echo);
                }
                self.auth.kbd_pending = Some(KbdPending { username, service });
                return self.send(w.into_vec());
            }
            other => Attempt {
                method: other.to_owned(),
                service,
                credential: base(other, CapturedSecret::None),
                persona_ok: false,
                with_signature: None,
                signature: None,
                new_password: None,
                responses: Vec::new(),
                query: None,
            },
        };
        self.decide(attempt).await
    }

    pub(crate) async fn on_info_response(&mut self, payload: Vec<u8>) -> Flow {
        let Some(pending) = self.auth.kbd_pending.take() else {
            return self
                .violation(
                    AnomalyKind::UnexpectedMessage,
                    |v| &v.unexpected_message,
                    "INFO_RESPONSE without request",
                )
                .await;
        };
        let kbd = self.persona.auth.keyboard_interactive.clone();
        let mut r = Reader::new(&payload);
        let _ = r.u8();
        let count = r.u32().ok().and_then(|c| usize::try_from(c).ok());
        let mut raw: Vec<Vec<u8>> = Vec::new();
        let well_formed = match count {
            Some(c) if c == kbd.prompts.len() => {
                let mut ok = true;
                for _ in 0..c {
                    match r.string() {
                        Ok(s) => raw.push(s.to_vec()),
                        Err(_) => {
                            ok = false;
                            break;
                        }
                    }
                }
                ok
            }
            _ => false,
        };
        if !well_formed {
            return self
                .violation(
                    AnomalyKind::MalformedMessage,
                    |v| &v.malformed_message,
                    "INFO_RESPONSE",
                )
                .await;
        }
        let secret = raw
            .get(kbd.secret_prompt)
            .map_or(CapturedSecret::None, |s| secret_from_bytes(s));
        let responses = raw
            .iter()
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect();
        let attempt = Attempt {
            method: "keyboard-interactive".into(),
            service: pending.service,
            credential: CapturedCredential {
                mechanism: "keyboard-interactive".into(),
                username: Some(pending.username),
                domain: None,
                workstation: None,
                secret,
            },
            persona_ok: true,
            with_signature: None,
            signature: None,
            new_password: None,
            responses,
            query: None,
        };
        self.decide(attempt).await
    }

    async fn decide(&mut self, attempt: Attempt) -> Flow {
        let policy = self
            .handler
            .auth_policy()
            .check(&self.conn, "ssh", &attempt.credential)
            .await;
        let principal = match &policy {
            AuthDecision::Accept { principal } if attempt.persona_ok => Some(principal.clone()),
            _ => None,
        };
        let username = attempt.credential.username.clone().unwrap_or_default();
        self.emit(SshEvent::Auth(Box::new(AuthAttempt {
            index: self.auth.requests,
            method: attempt.method.clone(),
            service: attempt.service.clone(),
            credential: attempt.credential.clone(),
            policy_decision: policy,
            accepted: principal.is_some(),
            with_signature: attempt.with_signature,
            signature: attempt.signature,
            new_password: attempt.new_password.clone(),
            responses: attempt.responses.clone(),
        })));
        if let Some((alg, blob)) = &attempt.query {
            if principal.is_some() && self.persona.auth.publickey.answer_queries {
                let mut w = Writer::message(msg::USERAUTH_PK_OK);
                w.string(alg).string(blob);
                return self.send(w.into_vec());
            }
            let counts = self.persona.auth.publickey.count_queries;
            return self.fail(&attempt.method, counts).await;
        }
        match principal {
            Some(principal) => self.succeed(username, principal, attempt.method).await,
            None => {
                let counts = attempt.method != "none" || self.persona.auth.count_none;
                self.fail(&attempt.method, counts).await
            }
        }
    }

    async fn succeed(&mut self, username: String, principal: String, method: String) -> Flow {
        let ms = self.pick_delay(self.persona.auth.success_delay);
        delay(ms).await;
        if self.client_ext_info && !self.persona.ext_info.before_auth_success.is_empty() {
            let exts = self.persona.ext_info.before_auth_success.clone();
            self.send_ext_info(&exts)?;
        }
        self.send(vec![msg::USERAUTH_SUCCESS])?;
        if self.enc.compression.delayed {
            self.enc.compression.delayed = false;
            self.enc.compression.activate_deflate();
        }
        if self.dec.compression.delayed {
            self.dec.compression.delayed = false;
            self.dec.compression.activate_inflate();
        }
        self.auth.authenticated = Some((username.clone(), principal.clone()));
        self.summary.username = Some(username.clone());
        self.summary.principal = Some(principal.clone());
        self.arm_keepalive();
        self.emit(SshEvent::AuthSuccess {
            username,
            principal,
            method,
        });
        Ok(())
    }

    async fn fail(&mut self, method: &str, counts: bool) -> Flow {
        let ms = {
            let a = &self.persona.auth;
            let delayed = a.failure_delay_methods.is_empty()
                || a.failure_delay_methods.iter().any(|m| m == method);
            if delayed {
                self.pick_delay(a.failure_delay)
            } else {
                0
            }
        };
        delay(ms).await;
        if counts {
            self.auth.failures = self.auth.failures.saturating_add(1);
        }
        let limit_hit = counts && self.auth.failures >= self.persona.auth.max_attempts;
        let action = self.persona.auth.on_max_attempts.clone();
        if !limit_hit || action.send_failure_first {
            self.send_failure()?;
        }
        if limit_hit {
            self.flush().await?;
            self.react(
                AnomalyKind::MaxAuthAttempts,
                action.reaction.clone(),
                format!("{} failed attempts", self.auth.failures),
            )
            .await?;
            if !action.send_failure_first {
                // Reaction was `ignore`: the client still needs an answer.
                self.send_failure()?;
            }
        }
        Ok(())
    }

    fn send_failure(&mut self) -> Flow {
        let mut w = Writer::message(msg::USERAUTH_FAILURE);
        w.name_list(&self.persona.auth.methods).bool(false);
        self.send(w.into_vec())
    }
}
