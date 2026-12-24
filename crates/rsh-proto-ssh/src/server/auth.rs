//! User authentication (RFC 4252, RFC 4256): capture every attempt, decide through the
//! caller's [`rsh_base::AuthPolicy`], answer as the persona says.

use rsh_base::{AuthDecision, CapturedCredential, CapturedSecret};
use sha2::{Digest, Sha256, Sha512};
use tokio::time::{Duration, Instant};

use super::{Flow, Session, msg, pause};
use crate::events::{AnomalyKind, AuthAttempt, GssapiOffer, HostbasedClient, SshEvent};
use crate::hostkey::fingerprint_sha256;
use crate::persona::{BannerTiming, Reaction, UserNameSuffixes};
use crate::userkey::{self, SignatureCheck};
use crate::wire::{Reader, Writer};

/// A keyboard-interactive exchange waiting for INFO_RESPONSE.
pub(crate) struct KbdPending {
    username: String,
    service: String,
}

/// A GSSAPI exchange waiting for the client's first token.
pub(crate) struct GssPending {
    username: String,
    service: String,
    mechanisms: Vec<Vec<u8>>,
}

/// Most mechanisms, and longest object identifier, kept from a GSSAPI request.
const MAX_MECHANISMS: u32 = 32;
const MAX_OID: usize = 256;
/// Most keyboard-interactive responses kept when the client sends more than were asked for.
const MAX_RESPONSES: usize = 16;

/// A `gssapi-with-mic` attempt with the token the client sent.
fn gssapi_attempt(pending: GssPending, token: Vec<u8>) -> Attempt {
    Attempt {
        method: "gssapi-with-mic".into(),
        service: pending.service,
        credential: CapturedCredential {
            mechanism: "gssapi-with-mic".into(),
            username: Some(pending.username),
            domain: None,
            workstation: None,
            secret: CapturedSecret::ChallengeResponse {
                scheme: "gssapi-with-mic".into(),
                challenge: Vec::new(),
                response: token.clone(),
                crackable: None,
            },
        },
        persona_ok: false,
        with_signature: None,
        signature: None,
        new_password: None,
        responses: Vec::new(),
        query: None,
        work: true,
        invalid_service: false,
        certificate: None,
        security_key: None,
        hostbased: None,
        gssapi: Some(GssapiOffer {
            mechanisms: pending.mechanisms,
            token,
        }),
    }
}

/// A keyboard-interactive attempt with the responses the client sent.
fn keyboard_attempt(pending: KbdPending, raw: &[Vec<u8>], secret_prompt: usize) -> Attempt {
    Attempt {
        method: "keyboard-interactive".into(),
        service: pending.service,
        credential: CapturedCredential {
            mechanism: "keyboard-interactive".into(),
            username: Some(pending.username),
            domain: None,
            workstation: None,
            secret: raw
                .get(secret_prompt)
                .map_or(CapturedSecret::None, |s| secret_from_bytes(s)),
        },
        persona_ok: true,
        with_signature: None,
        signature: None,
        new_password: None,
        responses: raw
            .iter()
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect(),
        query: None,
        work: true,
        invalid_service: false,
        certificate: None,
        security_key: None,
        hostbased: None,
        gssapi: None,
    }
}

/// The account and the style of a user name: the role is cut off first, then the style is
/// looked for in what is left and, when there is none there, in the role (`None`: there is
/// no style, or the persona knows no suffixes).
fn split_user_name(name: &[u8], suffixes: Option<UserNameSuffixes>) -> (&[u8], Option<&[u8]>) {
    let Some(x) = suffixes else {
        return (name, None);
    };
    // What comes before the first `c` of `s`, and what follows it.
    fn cut(s: &[u8], c: char) -> Option<(&[u8], &[u8])> {
        let mut b = [0u8; 4];
        let needle = c.encode_utf8(&mut b).as_bytes();
        let at = s.windows(needle.len()).position(|w| w == needle)?;
        Some((s.get(..at)?, s.get(at.checked_add(needle.len())?..)?))
    }
    let (user, role) = cut(name, x.role).map_or((name, None), |(u, r)| (u, Some(r)));
    match cut(user, x.style) {
        Some((account, style)) => (account, Some(style)),
        None => (
            user,
            role.and_then(|r| cut(r, x.style)).map(|(_, style)| style),
        ),
    }
}

/// What a request offers, as far as it can be read, for one the server ends the connection
/// on before weighing it.
fn offered_attempt(username: &str, service: &str, method: &str, mut r: Reader<'_>) -> Attempt {
    let mut attempt = Attempt {
        method: method.to_owned(),
        service: service.to_owned(),
        credential: CapturedCredential {
            mechanism: method.to_owned(),
            username: Some(username.to_owned()),
            domain: None,
            workstation: None,
            secret: CapturedSecret::None,
        },
        persona_ok: false,
        with_signature: None,
        signature: None,
        new_password: None,
        responses: Vec::new(),
        query: None,
        work: true,
        invalid_service: false,
        certificate: None,
        security_key: None,
        hostbased: None,
        gssapi: None,
    };
    let public_key = |algorithm: &[u8], blob: &[u8]| CapturedSecret::PublicKey {
        algorithm: String::from_utf8_lossy(algorithm).into_owned(),
        fingerprint_sha256: fingerprint_sha256(blob),
        blob: blob.to_vec(),
    };
    match method {
        "password" => {
            let change = r.bool().unwrap_or(false);
            if let Ok(password) = r.string() {
                attempt.credential.secret = secret_from_bytes(password);
                attempt.new_password = change
                    .then(|| r.string().ok().map(<[u8]>::to_vec))
                    .flatten();
            }
        }
        "publickey" | "publickey-hostbound-v00@openssh.com" => {
            attempt.credential.mechanism = "publickey".into();
            if let (Ok(signed), Ok(algorithm), Ok(blob)) = (r.bool(), r.string(), r.string()) {
                attempt.credential.secret = public_key(algorithm, blob);
                attempt.with_signature = Some(signed);
            }
        }
        "hostbased" => {
            if let (Ok(algorithm), Ok(blob)) = (r.string(), r.string()) {
                attempt.credential.secret = public_key(algorithm, blob);
                if let (Ok(host), Ok(user)) = (r.string(), r.string()) {
                    attempt.hostbased = Some(HostbasedClient {
                        host_name: String::from_utf8_lossy(host).into_owned(),
                        user_name: String::from_utf8_lossy(user).into_owned(),
                    });
                }
            }
        }
        _ => {}
    }
    attempt
}

/// The mechanisms of a `gssapi-with-mic` request, as far as they can be read.
fn gssapi_mechanisms(r: &mut Reader<'_>) -> Vec<Vec<u8>> {
    let count = r.u32().unwrap_or(0).min(MAX_MECHANISMS);
    (0..count)
        .map_while(|_| r.string().ok())
        .filter(|oid| oid.len() <= MAX_OID)
        .map(<[u8]>::to_vec)
        .collect()
}

/// Whether `oid` is one of the persona's hexadecimal identifiers.
fn mechanism_listed(listed: &[String], oid: &[u8]) -> bool {
    let hex: String = oid.iter().map(|b| format!("{b:02x}")).collect();
    listed.iter().any(|m| m.eq_ignore_ascii_case(&hex))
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
    /// The new password of a change, as sent.
    new_password: Option<Vec<u8>>,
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
    /// Host-based: what the client claims about itself.
    hostbased: Option<HostbasedClient>,
    /// GSSAPI: the mechanisms and token.
    gssapi: Option<GssapiOffer>,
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
            || c.over_limit
            || c.ca_signature != SignatureCheck::Valid
            || !(pol.ca_signature_algorithms.is_empty()
                || pol.ca_signature_algorithms.contains(&c.signature_algorithm))
            || !pol
                .trusted_ca_fingerprints
                .contains(&c.ca_fingerprint_sha256)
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
        let mut bad = false;
        let name = self.c_string("the service name", name, &mut bad).to_vec();
        let service = String::from_utf8_lossy(&name).into_owned();
        self.emit(SshEvent::ServiceRequest {
            service: service.clone(),
        });
        self.no_embedded_nul(bad, "SERVICE_REQUEST").await?;
        self.no_trailing_bytes("SERVICE_REQUEST", r.remaining())
            .await?;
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
        // Set when a string holds a NUL where the reference could not read it: the attempt
        // is recorded with the bytes as they came, then the reaction applies.
        let mut bad_nul = false;
        let user = self.c_string("the user name", user, &mut bad_nul);
        let service = self.c_string("the service name", service, &mut bad_nul);
        let method = self.c_string("the method name", method, &mut bad_nul);
        let service_raw = service.to_vec();
        let suffixes = self.persona.auth.user_name_suffixes;
        let (account_raw, style) = split_user_name(user, suffixes);
        let (user_raw, account_raw) = (user.to_vec(), account_raw.to_vec());
        let style = style.map(<[u8]>::to_vec);
        let username = String::from_utf8_lossy(user).into_owned();
        let account = String::from_utf8_lossy(&account_raw).into_owned();
        let service = String::from_utf8_lossy(service).into_owned();
        let method = String::from_utf8_lossy(method).into_owned();
        self.auth.last_user = Some(account.clone());
        self.auth.last_service = Some(service.clone());
        // A new request abandons the one still open: it is reported first, under its own
        // number.
        self.report_unfinished_auth();
        self.auth.requests = self.auth.requests.saturating_add(1);
        self.summary.auth_attempts = self.auth.requests;
        if self.auth.requests > self.persona.limits.max_auth_requests {
            self.report_undecided(offered_attempt(&username, &service, &method, r));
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
        let first_request = self.auth.first.is_none();
        match &self.auth.first {
            None => {
                self.auth.first = Some((account_raw.clone(), service_raw.clone()));
                self.auth.first_style = style;
            }
            Some((u, s)) if *u != account_raw || *s != service_raw => {
                let reaction = self.persona.auth.on_user_change.clone();
                // A request the connection ends on is not weighed: what it offered is
                // recorded here.
                if reaction.ends_connection() {
                    let offered = offered_attempt(&username, &service, &method, r.clone());
                    self.report_undecided(offered);
                }
                self.react(
                    AnomalyKind::UserChange,
                    reaction,
                    format!("user or service changed to {account}/{service}"),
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
            if reaction.ends_connection() {
                let offered = offered_attempt(&username, &service, &method, r.clone());
                self.report_undecided(offered);
            }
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
        let mut publickey_readable = false;
        // A signed request whose style is empty, which ends the connection if the key
        // would do.
        let mut empty_style = false;
        // A `password` change without its new password; a `publickey-hostbound` request
        // for another host key.
        let mut password_change_cut = false;
        let mut other_host = false;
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
                hostbased: None,
                gssapi: None,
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
                let password = self.c_string("the password", password, &mut bad_nul);
                let new_password = if change {
                    r.string().ok().map(|p| {
                        let p = self.c_string("the new password", p, &mut bad_nul);
                        p.to_vec()
                    })
                } else {
                    None
                };
                password_change_cut = change && new_password.is_none();
                let refused_change = change && persona.auth.refuse_password_change;
                let refused_empty = persona.auth.refuse_empty_password && password.is_empty();
                // A change the server does not support, or cannot read, is refused before
                // anybody looks at the password.
                self.auth.attempted |=
                    offered("password") && !refused_change && !password_change_cut;
                Attempt {
                    method: method.clone(),
                    service,
                    credential: base("password", secret_from_bytes(password)),
                    persona_ok: offered("password") && !refused_change && !refused_empty,
                    with_signature: None,
                    signature: None,
                    new_password,
                    responses: Vec::new(),
                    query: None,
                    work: !refused_change && !refused_empty,
                    invalid_service,
                    certificate: None,
                    security_key: None,
                    hostbased: None,
                    gssapi: None,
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
                let alg = self.c_string("the algorithm name", alg, &mut bad_nul);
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
                other_host = !hostbound_ok;
                let key_type = userkey::blob_key_type(blob).unwrap_or_default();
                let parsed_cert = userkey::certificate_base_type(&key_type)
                    .map(|_| userkey::parse_certificate(blob));
                // A key that is read in full, fits an algorithm the server takes and is not
                // too short: only then does the reference check it, count the request as a
                // login attempt and read the request to its end.
                let usable = alg_ok
                    && userkey::usable_key(blob, &alg_s, persona.auth.publickey.minimum_rsa_bits);
                publickey_readable = usable;
                let accounts = &persona.auth.accounts;
                let account_exists = accounts.is_empty() || accounts.contains(&account);
                self.auth.attempted |= offered("publickey") && usable && account_exists;
                if !has_sig {
                    let cert_ok = match &parsed_cert {
                        None => true,
                        Some(None) => false,
                        Some(Some(c)) => self.certificate_acceptable(c, &account, None),
                    };
                    Attempt {
                        method: method.clone(),
                        service,
                        credential,
                        persona_ok: offered("publickey") && usable && hostbound_ok && cert_ok,
                        with_signature: Some(false),
                        signature: None,
                        new_password: None,
                        responses: Vec::new(),
                        query: Some((alg.to_vec(), blob.to_vec())),
                        work: true,
                        invalid_service,
                        certificate: parsed_cert.flatten(),
                        security_key: None,
                        hostbased: None,
                        gssapi: None,
                    }
                } else {
                    // With user name suffixes the signature covers the account and the
                    // style of the connection's first request, not the name as sent.
                    let first_style = self.auth.first_style.clone();
                    let signed_user = match suffixes {
                        Some(x) => {
                            let mut name = account_raw.clone();
                            if let Some(s) = &first_style {
                                let mut c = [0u8; 4];
                                name.extend_from_slice(x.style.encode_utf8(&mut c).as_bytes());
                                name.extend_from_slice(s);
                            }
                            name
                        }
                        None => user_raw.clone(),
                    };
                    empty_style = suffixes.is_some() && first_style.is_some_and(|s| s.is_empty());
                    let verification = match (sig, &self.session_id) {
                        (Some(sig), Some(sid)) => {
                            let mut data = Writer::new();
                            data.string(sid)
                                .u8(msg::USERAUTH_REQUEST)
                                .string(&signed_user)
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
                            &account,
                            verification.security_key.as_ref(),
                        ),
                        (Some(_), None) => false,
                    };
                    Attempt {
                        method: method.clone(),
                        service,
                        credential,
                        // With an empty style the reference gives up before it looks at
                        // the signature, so only what the key itself allows counts.
                        persona_ok: offered("publickey")
                            && usable
                            && hostbound_ok
                            && (check == SignatureCheck::Valid || empty_style)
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
                        hostbased: None,
                        gssapi: None,
                    }
                }
            }
            "keyboard-interactive" if offered("keyboard-interactive") => {
                self.auth.attempted = true;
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
                // RFC 4256 §3.1: a language tag and the submethods end the request.
                let (Ok(_), Ok(submethods)) = (r.string(), r.string()) else {
                    return self
                        .violation(
                            AnomalyKind::MalformedMessage,
                            |v| &v.malformed_message,
                            "keyboard-interactive request",
                        )
                        .await;
                };
                self.c_string("the submethods", submethods, &mut bad_nul);
                self.no_embedded_nul(bad_nul, "USERAUTH_REQUEST").await?;
                self.no_trailing_bytes("USERAUTH_REQUEST", r.remaining())
                    .await?;
                pause(self.user_delay_remaining("keyboard-interactive", started)).await;
                return self.send(w.into_vec());
            }
            "hostbased" => {
                // RFC 4252 §9. A request that cannot be read is refused all the same.
                let fields = (|| {
                    Some((
                        r.string().ok()?,
                        r.string().ok()?,
                        r.string().ok()?,
                        r.string().ok()?,
                        r.string().ok()?,
                    ))
                })();
                let accounts = &persona.auth.accounts;
                self.auth.attempted |=
                    offered("hostbased") && (accounts.is_empty() || accounts.contains(&account));
                let mut credential = base("hostbased", CapturedSecret::None);
                let mut claim = None;
                let mut signature = None;
                if let Some((alg, blob, host, user, sig)) = fields {
                    let algorithm = String::from_utf8_lossy(alg).into_owned();
                    credential.secret = CapturedSecret::PublicKey {
                        algorithm: algorithm.clone(),
                        fingerprint_sha256: fingerprint_sha256(blob),
                        blob: blob.to_vec(),
                    };
                    claim = Some(HostbasedClient {
                        host_name: String::from_utf8_lossy(host).into_owned(),
                        user_name: String::from_utf8_lossy(user).into_owned(),
                    });
                    signature = Some(match &self.session_id {
                        Some(sid) => {
                            let mut data = Writer::new();
                            data.string(sid)
                                .u8(msg::USERAUTH_REQUEST)
                                .string(&user_raw)
                                .string(&service_raw)
                                .str(&method)
                                .string(alg)
                                .string(blob)
                                .string(host)
                                .string(user);
                            userkey::verify_signature_ex(blob, &algorithm, sig, data.as_slice())
                                .check
                        }
                        None => SignatureCheck::Invalid,
                    });
                }
                Attempt {
                    method: method.clone(),
                    service,
                    credential,
                    persona_ok: false,
                    with_signature: signature.map(|_| true),
                    signature,
                    new_password: None,
                    responses: Vec::new(),
                    query: None,
                    work: true,
                    invalid_service,
                    certificate: None,
                    security_key: None,
                    hostbased: claim,
                    gssapi: None,
                }
            }
            "gssapi-with-mic" => {
                let mechanisms = gssapi_mechanisms(&mut r);
                let taken = mechanisms
                    .iter()
                    .find(|oid| mechanism_listed(&persona.auth.gssapi_mechanisms, oid))
                    .filter(|_| {
                        let accounts = &persona.auth.gssapi_accounts;
                        offered("gssapi-with-mic")
                            && (accounts.is_empty() || accounts.contains(&account))
                    });
                if let Some(oid) = taken {
                    self.auth.attempted = true;
                    let mut w = Writer::message(msg::USERAUTH_GSSAPI_RESPONSE);
                    w.string(oid);
                    self.auth.gss_pending = Some(GssPending {
                        username,
                        service,
                        mechanisms,
                    });
                    return self.send(w.into_vec());
                }
                Attempt {
                    method: method.clone(),
                    service,
                    credential: base("gssapi-with-mic", CapturedSecret::None),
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
                    hostbased: None,
                    gssapi: Some(GssapiOffer {
                        mechanisms,
                        token: Vec::new(),
                    }),
                }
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
                hostbased: None,
                gssapi: None,
            },
        };
        if let Err(stop) = self.no_embedded_nul(bad_nul, "USERAUTH_REQUEST").await {
            self.report_undecided(attempt);
            return Err(stop);
        }
        // A change of password without the new one cannot be read.
        if password_change_cut {
            self.report_undecided(attempt);
            return self
                .violation(
                    AnomalyKind::MalformedMessage,
                    |v| &v.malformed_message,
                    "password change without a new password",
                )
                .await;
        }
        if other_host && let Some(reaction) = self.persona.violations.hostbound_mismatch.clone() {
            self.report_undecided(attempt);
            return self
                .react(
                    AnomalyKind::MalformedMessage,
                    reaction,
                    "publickey-hostbound for another host key".into(),
                )
                .await;
        }
        // What the reference reads to the end. For a public key it does so only once it knows
        // the algorithm and can read the key; host-based and GSSAPI requests are not checked.
        let read_to_the_end = match attempt.method.as_str() {
            "none" | "password" => true,
            "publickey" | "publickey-hostbound-v00@openssh.com" => publickey_readable,
            _ => false,
        };
        if read_to_the_end {
            let left = r.remaining();
            if let Err(stop) = self.no_trailing_bytes("USERAUTH_REQUEST", left).await {
                // The connection ends here: the credential is still reported.
                self.report_undecided(attempt);
                return Err(stop);
            }
        }
        self.decide(attempt, started, empty_style).await
    }

    /// The token that follows our choice of a GSSAPI mechanism. It is captured and the
    /// attempt refused: there is no key to verify it with.
    pub(crate) async fn on_gssapi_token(&mut self, payload: Vec<u8>) -> Flow {
        let Some(pending) = self.auth.gss_pending.take() else {
            return Ok(());
        };
        let mut r = Reader::new(&payload);
        let _ = r.u8();
        let token = r.string().map(<[u8]>::to_vec).unwrap_or_default();
        self.decide(gssapi_attempt(pending, token), Instant::now(), false)
            .await
    }

    /// The error token of a client that could not go on. It is captured; nothing is answered,
    /// and the client goes on with its next request.
    pub(crate) fn on_gssapi_error_token(&mut self, payload: &[u8]) {
        if let Some(pending) = self.auth.gss_pending.take() {
            let mut r = Reader::new(payload);
            let _ = r.u8();
            let token = r.string().map(<[u8]>::to_vec).unwrap_or_default();
            self.report_undecided(gssapi_attempt(pending, token));
        }
    }

    /// Reports attempts the client opened (GSSAPI, keyboard-interactive) and never finished.
    pub(crate) fn report_unfinished_auth(&mut self) {
        if let Some(pending) = self.auth.gss_pending.take() {
            self.report_undecided(gssapi_attempt(pending, Vec::new()));
        }
        if let Some(pending) = self.auth.kbd_pending.take() {
            self.report_undecided(keyboard_attempt(pending, &[], 0));
        }
    }

    /// Reports an attempt that ends without a verdict.
    fn report_undecided(&mut self, attempt: Attempt) {
        self.report_attempt(&attempt, AuthDecision::Reject, false);
    }

    fn report_attempt(&self, attempt: &Attempt, policy: AuthDecision, accepted: bool) {
        self.emit(SshEvent::Auth(Box::new(AuthAttempt {
            index: self.auth.requests,
            method: attempt.method.clone(),
            service: attempt.service.clone(),
            credential: attempt.credential.clone(),
            policy_decision: policy,
            accepted,
            with_signature: attempt.with_signature,
            signature: attempt.signature,
            new_password: attempt
                .new_password
                .as_deref()
                .map(|p| String::from_utf8_lossy(p).into_owned()),
            new_secret: attempt.new_password.as_deref().map(secret_from_bytes),
            responses: attempt.responses.clone(),
            certificate: attempt.certificate.clone(),
            security_key: attempt.security_key.clone(),
            hostbased: attempt.hostbased.clone(),
            gssapi: attempt.gssapi.clone(),
        })));
    }

    pub(crate) async fn on_info_response(&mut self, payload: Vec<u8>) -> Flow {
        if self.auth.gss_pending.is_some() {
            return self.on_gssapi_token(payload).await;
        }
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
        // What can be read is kept even when the count is wrong: it may be a password.
        let expected = kbd.prompts.len();
        let most = count.unwrap_or(0).min(expected.max(MAX_RESPONSES));
        let raw: Vec<Vec<u8>> = (0..most)
            .map_while(|_| r.string().ok().map(<[u8]>::to_vec))
            .collect();
        if count != Some(expected) || raw.len() != expected {
            self.report_undecided(keyboard_attempt(pending, &raw, kbd.secret_prompt));
            return self
                .violation(
                    AnomalyKind::MalformedMessage,
                    |v| &v.malformed_message,
                    "INFO_RESPONSE",
                )
                .await;
        }
        let mut bad_nul = false;
        let raw: Vec<Vec<u8>> = raw
            .iter()
            .map(|a| self.c_string("a response", a, &mut bad_nul).to_vec())
            .collect();
        let attempt = keyboard_attempt(pending, &raw, kbd.secret_prompt);
        if let Err(stop) = self.no_embedded_nul(bad_nul, "INFO_RESPONSE").await {
            self.report_undecided(attempt);
            return Err(stop);
        }
        if let Err(stop) = self.no_trailing_bytes("INFO_RESPONSE", r.remaining()).await {
            self.report_undecided(attempt);
            return Err(stop);
        }
        self.decide(attempt, Instant::now(), false).await
    }

    /// The account a user name names (`auth.user_name_suffixes`).
    fn account_of(&self, name: &str) -> String {
        let (account, _) = split_user_name(name.as_bytes(), self.persona.auth.user_name_suffixes);
        String::from_utf8_lossy(account).into_owned()
    }

    /// The policy's verdict, and what happens on the wire. `gives_up`: a credential that
    /// would be accepted ends the connection instead (see [`UserNameSuffixes`]).
    async fn decide(&mut self, attempt: Attempt, started: Instant, gives_up: bool) -> Flow {
        let typed = attempt.credential.username.clone().unwrap_or_default();
        let username = self.account_of(&typed);
        // The policy knows the account, whatever followed its name.
        let mut credential = attempt.credential.clone();
        credential.username = credential.username.map(|_| username.clone());
        let policy = self
            .handler
            .auth_policy()
            .check(&self.conn, "ssh", &credential)
            .await;
        let would_accept = matches!(policy, AuthDecision::Accept { .. }) && attempt.persona_ok;
        let principal = match &policy {
            AuthDecision::Accept { principal }
                if attempt.persona_ok && !attempt.invalid_service && !gives_up =>
            {
                Some(principal.clone())
            }
            _ => None,
        };
        // A plain key the policy accepts is noted, whatever its signature turns out to be.
        if attempt.certificate.is_none()
            && matches!(attempt.credential.secret, CapturedSecret::PublicKey { .. })
            && matches!(policy, AuthDecision::Accept { .. })
        {
            self.auth.key_debugs = self.auth.key_debugs.saturating_add(1);
        }
        self.report_attempt(&attempt, policy, principal.is_some());
        if gives_up && would_accept && attempt.query.is_none() {
            return self
                .react(
                    AnomalyKind::UserChange,
                    Reaction::Close,
                    "signed request for a name with an empty style".to_owned(),
                )
                .await;
        }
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
            Some(principal) => {
                let policy = &self.persona.auth.publickey.certificates;
                if policy.apply_force_command {
                    self.auth.forced_command =
                        attempt.certificate.as_ref().and_then(forced_command);
                }
                if policy.permissions.is_some() {
                    self.auth.permits = attempt.certificate.as_ref().map(|c| c.permits);
                }
                let options = attempt.certificate.as_ref().map(granted_options);
                self.succeed(username, principal, attempt.method).await?;
                self.send_key_debugs()?;
                self.send_options_debug(options)
            }
            None => {
                let a = &self.persona.auth;
                let free_none = a.none_free_on_first_request && self.auth.requests == 1;
                // A GSSAPI request naming only mechanisms the server does not take up.
                let unusable = a.unusable_gssapi_uncounted
                    && a.methods.iter().any(|m| m == "gssapi-with-mic")
                    && attempt.gssapi.as_ref().is_some_and(|g| {
                        !g.mechanisms.is_empty()
                            && !g
                                .mechanisms
                                .iter()
                                .any(|m| mechanism_listed(&a.gssapi_mechanisms, m))
                    });
                let counts =
                    !unusable && (attempt.method != "none" || (a.count_none && !free_none));
                self.fail(&attempt.method, counts, attempt.work, started)
                    .await
            }
        }
    }

    /// The persona's DEBUG messages about the keys that were looked up.
    fn send_key_debugs(&mut self) -> Flow {
        let owed = std::mem::take(&mut self.auth.key_debugs);
        let Some(text) = self.persona.auth.publickey.accepted_key_debug.clone() else {
            return Ok(());
        };
        let text = self.render(&text, "");
        for _ in 0..owed {
            let mut w = Writer::message(msg::DEBUG);
            w.bool(false).str(&text).str("");
            self.send(w.into_vec())?;
        }
        Ok(())
    }

    /// The persona's DEBUG message that tells a certificate's holder what it may do.
    fn send_options_debug(&mut self, options: Option<String>) -> Flow {
        let policy = &self.persona.auth.publickey.certificates.permissions;
        let text = policy.as_ref().and_then(|p| p.options_debug.as_ref());
        let (Some(text), Some(options)) = (text, options) else {
            return Ok(());
        };
        let mut w = Writer::message(msg::DEBUG);
        w.bool(false)
            .str(&text.replace("{options}", &options))
            .str("");
        self.send(w.into_vec())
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

/// The command a certificate forces, if it carries a `force-command` option.
fn forced_command(c: &userkey::Certificate) -> Option<Vec<u8>> {
    let (_, data) = c
        .critical_options
        .iter()
        .find(|(name, _)| name == "force-command")?;
    Reader::new(data).string().ok().map(<[u8]>::to_vec)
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

/// The options a certificate grants, as `{options}` of the persona's DEBUG message.
fn granted_options(c: &userkey::Certificate) -> String {
    let p = c.permits;
    let forced = c.critical_options.iter().any(|(n, _)| n == "force-command");
    [
        (p.agent_forwarding, "agent-forwarding"),
        (forced, "command"),
        (p.no_touch_required, "no-touch-required"),
        (p.port_forwarding, "port-forwarding"),
        (p.pty, "pty"),
        (p.user_rc, "user-rc"),
        (p.x11_forwarding, "x11-forwarding"),
    ]
    .iter()
    .filter(|(granted, _)| *granted)
    .map(|(_, name)| format!(" {name}"))
    .collect()
}
