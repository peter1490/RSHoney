//! User authentication (RFC 4252, RFC 4256): capture every attempt, decide through the
//! caller's [`rsh_base::AuthPolicy`], answer as the persona says.

use rsh_base::{AuthDecision, CapturedCredential, CapturedSecret};
use sha2::{Digest, Sha256, Sha512};
use tokio::time::{Duration, Instant};

use super::{Flow, Session, msg, pause};
use crate::events::{AnomalyKind, AuthAttempt, SshEvent};
use crate::hostkey::fingerprint_sha256;
use crate::persona::BannerTiming;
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
    /// Whether `failure_delay` (the cost of a real verification) applies on failure.
    work: bool,
    /// Service other than `ssh-connection` under `unknown_service_fails_auth`.
    invalid_service: bool,
    /// Public key: the certificate, when the key is one.
    certificate: Option<userkey::Certificate>,
    /// Public key: security-key signature details.
    security_key: Option<userkey::SecurityKeySignature>,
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

impl Session {
    /// Per-server secret for per-user delays: a hash of the host keys' public parts, so it
    /// is stable for a decoy and unknowable to a client.
    fn timing_secret(&self) -> u64 {
        let mut h = Sha256::new();
        for k in self.handler.host_keys().keys() {
            h.update(k.public_blob());
        }
        let d = h.finalize();
        let mut b = [0u8; 8];
        for (dst, src) in b.iter_mut().zip(d.iter()) {
            *dst = *src;
        }
        u64::from_be_bytes(b)
    }

    /// What remains of the persona's per-user minimum response time since `started`.
    fn user_delay_remaining(&self, method: &str, started: Instant) -> Duration {
        let Some(ud) = &self.persona.auth.user_delay else {
            return Duration::ZERO;
        };
        if ud.exempt_methods.iter().any(|m| m == method) {
            return Duration::ZERO;
        }
        let user = self.auth.last_user.clone().unwrap_or_default();
        let mut h = Sha512::new();
        h.update(self.timing_secret().to_string().as_bytes());
        h.update(user.as_bytes());
        let d = h.finalize();
        let mut b = [0u8; 4];
        for (dst, src) in b.iter_mut().zip(d.iter()) {
            *dst = *src;
        }
        let per_user = (u128::from(u32::from_be_bytes(b)) * u128::from(ud.spread_us)) >> 32;
        let base_us = ud
            .base_us
            .saturating_add(u64::try_from(per_user).unwrap_or(0));
        let elapsed = started.elapsed();
        if ud.max_elapsed_us > 0 && elapsed > Duration::from_micros(ud.max_elapsed_us) {
            return Duration::ZERO;
        }
        let mut target = Duration::from_micros(base_us);
        if ud.double_until_elapsed && !target.is_zero() {
            let mut rounds = 0u8;
            while target < elapsed && rounds < 64 {
                target = target.saturating_mul(2);
                rounds = rounds.saturating_add(1);
            }
        }
        target.saturating_sub(elapsed)
    }

    /// Whether a user certificate passes the persona's checks: user certificate, valid CA
    /// signature by a trusted CA, principal, validity window, critical options.
    fn certificate_acceptable(
        &self,
        c: &userkey::Certificate,
        username: &str,
        sk: Option<&userkey::SecurityKeySignature>,
    ) -> bool {
        let pol = &self.persona.auth.publickey.certificates;
        if c.kind != 1
            || c.ca_signature != SignatureCheck::Valid
            || !pol
                .trusted_ca_fingerprints
                .iter()
                .any(|f| *f == c.ca_fingerprint_sha256)
        {
            return false;
        }
        if pol.require_principal {
            let matches = if c.principals.is_empty() {
                pol.empty_principals_match_any
            } else {
                c.principals.iter().any(|p| p == username)
            };
            if !matches {
                return false;
            }
        }
        if pol.check_validity {
            let now = rsh_base::unix_seconds(self.env.as_ref());
            if now < c.valid_after || now >= c.valid_before {
                return false;
            }
        }
        for (name, data) in &c.critical_options {
            match name.as_str() {
                "force-command" => {}
                "source-address" => {
                    let list = Reader::new(data).string_lossy().unwrap_or_default();
                    if !source_address_matches(&list, self.conn.peer.ip()) {
                        return false;
                    }
                }
                "verify-required" => {
                    if !sk.is_some_and(|s| s.user_verification) {
                        return false;
                    }
                }
                _ if pol.refuse_unknown_critical_options => return false,
                _ => {}
            }
        }
        true
    }

    /// Whether in-authentication EXT_INFO may go to this client.
    fn in_auth_ext_info_allowed(&self) -> bool {
        self.client_ext_info
            && self
                .persona
                .ext_info
                .in_auth_requires_client_extension
                .as_ref()
                .is_none_or(|name| self.client_extensions.iter().any(|n| n == name))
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
        if self.auth.authenticated.is_some()
            && let Some(reaction) = self.persona.auth.after_success.clone()
        {
            return self
                .react(
                    AnomalyKind::UnexpectedMessage,
                    reaction,
                    format!("SERVICE_REQUEST {service} after authentication"),
                )
                .await;
        }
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
        let started = Instant::now();
        if self.auth.authenticated.is_some() {
            if let Some(reaction) = self.persona.auth.after_success.clone() {
                return self
                    .react(
                        AnomalyKind::UnexpectedMessage,
                        reaction,
                        "USERAUTH_REQUEST after authentication".into(),
                    )
                    .await;
            }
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
        self.auth.last_service = Some(service.clone());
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
        let first_request = self.auth.first.is_none();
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
        if first_request
            && !self.persona.ext_info.at_first_auth_request.is_empty()
            && self.in_auth_ext_info_allowed()
        {
            let exts = self.persona.ext_info.at_first_auth_request.clone();
            self.send_ext_info(&exts)?;
        }
        let invalid_service =
            service != "ssh-connection" && self.persona.auth.unknown_service_fails_auth;
        if service != "ssh-connection" && !invalid_service {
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
                work: true,
                invalid_service,
                certificate: None,
                security_key: None,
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
                let refused_change = change && persona.auth.refuse_password_change;
                Attempt {
                    method: method.clone(),
                    service,
                    credential: base("password", secret_from_bytes(password)),
                    persona_ok: offered("password") && !refused_change,
                    with_signature: None,
                    signature: None,
                    new_password,
                    responses: Vec::new(),
                    query: None,
                    work: !refused_change,
                    invalid_service,
                    certificate: None,
                    security_key: None,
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
                let key_type = userkey::blob_key_type(blob).unwrap_or_default();
                let parsed_cert = userkey::certificate_base_type(&key_type)
                    .map(|_| userkey::parse_certificate(blob));
                if !has_sig {
                    let cert_ok = match &parsed_cert {
                        None => true,
                        Some(None) => false,
                        Some(Some(c)) => self.certificate_acceptable(c, &username, None),
                    };
                    Attempt {
                        method: method.clone(),
                        service,
                        credential,
                        persona_ok: offered("publickey") && alg_ok && hostbound_ok && cert_ok,
                        with_signature: Some(false),
                        signature: None,
                        new_password: None,
                        responses: Vec::new(),
                        query: Some((alg.to_vec(), blob.to_vec())),
                        work: true,
                        invalid_service,
                        certificate: parsed_cert.flatten(),
                        security_key: None,
                    }
                } else {
                    let verification = match (sig, &self.session_id) {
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
                            userkey::verify_signature_ex(blob, &alg_s, sig, data.as_slice())
                        }
                        _ => userkey::Verification {
                            check: SignatureCheck::Invalid,
                            certificate: parsed_cert.clone().flatten(),
                            security_key: None,
                        },
                    };
                    let check = verification.check;
                    let sk_policy = persona.auth.publickey.security_keys;
                    let sk_ok = verification.security_key.as_ref().is_none_or(|sk| {
                        (!sk_policy.require_user_presence || sk.user_presence)
                            && (!sk_policy.require_user_verification || sk.user_verification)
                    });
                    let cert_ok = match (&parsed_cert, &verification.certificate) {
                        (None, _) => true,
                        (Some(_), Some(c)) => self.certificate_acceptable(
                            c,
                            &username,
                            verification.security_key.as_ref(),
                        ),
                        (Some(_), None) => false,
                    };
                    Attempt {
                        method: method.clone(),
                        service,
                        credential,
                        persona_ok: offered("publickey")
                            && alg_ok
                            && hostbound_ok
                            && check == SignatureCheck::Valid
                            && sk_ok
                            && cert_ok,
                        with_signature: Some(true),
                        signature: Some(check),
                        new_password: None,
                        responses: Vec::new(),
                        query: None,
                        work: true,
                        invalid_service,
                        certificate: verification.certificate,
                        security_key: verification.security_key,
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
                pause(self.user_delay_remaining("keyboard-interactive", started)).await;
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
                work: true,
                invalid_service,
                certificate: None,
                security_key: None,
            },
        };
        self.decide(attempt, started).await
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
            work: true,
            invalid_service: false,
            certificate: None,
            security_key: None,
        };
        self.decide(attempt, Instant::now()).await
    }

    async fn decide(&mut self, attempt: Attempt, started: Instant) -> Flow {
        let policy = self
            .handler
            .auth_policy()
            .check(&self.conn, "ssh", &attempt.credential)
            .await;
        let would_accept = matches!(policy, AuthDecision::Accept { .. }) && attempt.persona_ok;
        let principal = match &policy {
            AuthDecision::Accept { principal }
                if attempt.persona_ok && !attempt.invalid_service =>
            {
                Some(principal.clone())
            }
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
            certificate: attempt.certificate.clone(),
            security_key: attempt.security_key.clone(),
        })));
        if attempt.invalid_service && would_accept && attempt.query.is_none() {
            // The credential is right but the service is not: the reference gives up.
            pause(self.pick_duration(self.persona.auth.success_delay)).await;
            let reaction = self.persona.auth.on_unknown_service.clone();
            return self
                .react(
                    AnomalyKind::UnknownService,
                    reaction,
                    attempt.service.clone(),
                )
                .await;
        }
        if let Some((alg, blob)) = &attempt.query {
            if principal.is_some() && self.persona.auth.publickey.answer_queries {
                pause(self.user_delay_remaining(&attempt.method, started)).await;
                let mut w = Writer::message(msg::USERAUTH_PK_OK);
                w.string(alg).string(blob);
                return self.send(w.into_vec());
            }
            let counts = self.persona.auth.publickey.count_queries;
            return self
                .fail(&attempt.method, counts, attempt.work, started)
                .await;
        }
        match principal {
            Some(principal) => self.succeed(username, principal, attempt.method).await,
            None => {
                let a = &self.persona.auth;
                let free_none = a.none_free_on_first_request && self.auth.requests == 1;
                let counts = attempt.method != "none" || (a.count_none && !free_none);
                self.fail(&attempt.method, counts, attempt.work, started)
                    .await
            }
        }
    }

    async fn succeed(&mut self, username: String, principal: String, method: String) -> Flow {
        pause(self.pick_duration(self.persona.auth.success_delay)).await;
        if self.in_auth_ext_info_allowed() && !self.persona.ext_info.before_auth_success.is_empty()
        {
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
        if let Some(a) = self.persona.connection.hostkeys_announcement.clone() {
            self.flush().await?;
            pause(self.pick_duration(a.delay)).await;
            let mut w = Writer::message(msg::GLOBAL_REQUEST);
            w.str(&a.request).bool(false);
            let keys = self.handler.host_keys().keys().to_vec();
            for t in &a.key_types {
                for k in keys.iter().filter(|k| k.key_type() == t.as_str()) {
                    w.string(k.public_blob());
                }
            }
            self.send(w.into_vec())?;
        }
        Ok(())
    }

    async fn fail(&mut self, method: &str, counts: bool, work: bool, started: Instant) -> Flow {
        let wait = {
            let a = &self.persona.auth;
            let delayed = a.failure_delay_methods.is_empty()
                || a.failure_delay_methods.iter().any(|m| m == method);
            if delayed && work {
                self.pick_duration(a.failure_delay)
            } else {
                Duration::ZERO
            }
        };
        pause(wait).await;
        pause(self.user_delay_remaining(method, started)).await;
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

/// Whether `ip` is in a certificate's `source-address` list (comma-separated addresses and
/// CIDR blocks). A malformed entry matches nothing.
fn source_address_matches(list: &str, ip: std::net::IpAddr) -> bool {
    list.split(',').take(64).any(|entry| {
        let entry = entry.trim();
        let (addr, bits) = match entry.split_once('/') {
            Some((a, b)) => (a, b.parse::<u32>().ok()),
            None => (entry, None),
        };
        let Ok(net) = addr.parse::<std::net::IpAddr>() else {
            return false;
        };
        match (net, ip) {
            (std::net::IpAddr::V4(n), std::net::IpAddr::V4(i)) => {
                let bits = bits.unwrap_or(32);
                if bits > 32 {
                    return false;
                }
                let mask = u32::MAX
                    .checked_shl(32u32.saturating_sub(bits))
                    .unwrap_or(0);
                (u32::from(n) & mask) == (u32::from(i) & mask)
            }
            (std::net::IpAddr::V6(n), std::net::IpAddr::V6(i)) => {
                let bits = bits.unwrap_or(128);
                if bits > 128 {
                    return false;
                }
                let mask = u128::MAX
                    .checked_shl(128u32.saturating_sub(bits))
                    .unwrap_or(0);
                (u128::from(n) & mask) == (u128::from(i) & mask)
            }
            _ => false,
        }
    })
}
