//! Bind: simple, SASL (PLAIN, token exchanges, refused mechanisms) and vendor
//! authentication choices, with the persona's outcome table.

use std::sync::Arc;
use std::time::Duration;

use rsh_base::{AuthDecision, CapturedCredential, CapturedSecret, Mechanism, TokenStep};

use super::{Conn, Identity, SaslState, Tpl, lossy};
use crate::binding::{self, ChannelBinding};
use crate::events::EndReason;
use crate::events::{AnomalyKind, BindEvent, IdentityClass, LdapEvent};
use crate::msg::{BindAuth, BindRequest, Control, ProtocolOp};
use crate::octets::Octets;
use crate::overlay::password_digest;
use crate::persona::{
    ControlOp, IdentityForm, MethodMatch, OtherAuthRole, Outcome, Permit, SaslBehaviour, Situation,
    TokenField,
};
use crate::store::{DirectoryStore, EntryId, IndexQuery};

pub(super) const SERVICE: &str = "ldap";

/// Everything known about a bind when answering it.
struct BindFacts {
    method: &'static str,
    mechanism: Option<String>,
    leg: u32,
    credential: Option<CapturedCredential>,
    decision: Option<AuthDecision>,
    outcome: Outcome,
    principal: Option<String>,
    entry: Option<EntryId>,
    token: Option<Vec<u8>>,
    field: TokenField,
    /// The exchange continues with the next bind request.
    keep_exchange: bool,
    binding: Option<ChannelBinding>,
}

impl BindFacts {
    fn new(method: &'static str, outcome: Outcome) -> Self {
        Self {
            method,
            mechanism: None,
            leg: 1,
            credential: None,
            decision: None,
            outcome,
            principal: None,
            entry: None,
            token: None,
            field: TokenField::ServerSaslCreds,
            keep_exchange: false,
            binding: None,
        }
    }
}

/// Whether the NTLM AUTHENTICATE in `token` (bare or wrapped) asks for signing or sealing.
fn asks_protection(token: &[u8]) -> bool {
    const HEAD: &[u8] = b"NTLMSSP\0\x03\0\0\0";
    // The flags follow the signature, the type and six fields of eight octets.
    const FLAGS_AT: usize = 60;
    const SIGN_OR_SEAL: u8 = 0x30;
    token
        .windows(HEAD.len())
        .position(|w| w == HEAD)
        .and_then(|at| token.get(at.saturating_add(FLAGS_AT)))
        .is_some_and(|flags| flags & SIGN_OR_SEAL != 0)
}

/// Splits a bind name into (user, domain) for the captured credential.
pub(super) fn split_name(name: &str) -> (String, Option<String>) {
    if !name.contains('=') {
        if let Some((d, u)) = name.split_once('\\') {
            return (u.to_owned(), Some(d.to_owned()));
        }
        if let Some((u, d)) = name.rsplit_once('@') {
            return (u.to_owned(), Some(d.to_owned()));
        }
    }
    (name.to_owned(), None)
}

/// `name` up to its first NUL, without the spaces around it.
fn trimmed(name: &[u8]) -> &[u8] {
    let mut n = name.split(|b| *b == 0).next().unwrap_or_default();
    while let [b' ', rest @ ..] = n {
        n = rest;
    }
    while let [rest @ .., b' '] = n {
        n = rest;
    }
    n
}

pub(super) fn secret_of(pw: &[u8]) -> CapturedSecret {
    if pw.is_empty() {
        return CapturedSecret::None;
    }
    match std::str::from_utf8(pw) {
        Ok(s) => CapturedSecret::Plaintext {
            password: s.to_owned(),
        },
        Err(_) => CapturedSecret::PlaintextBytes {
            password: pw.to_vec(),
        },
    }
}

impl Conn {
    pub(crate) async fn bind(
        &mut self,
        id: i64,
        req: BindRequest,
        controls: &[Control],
    ) -> Result<(), EndReason> {
        let t0 = self.env.monotonic();
        self.summary.binds = self.summary.binds.saturating_add(1);
        let mut tpl = Tpl {
            dn: lossy(&req.name),
            user: lossy(&req.name),
            ..Tpl::default()
        };
        let method = match &req.auth {
            BindAuth::Simple(_) => "simple",
            BindAuth::Sasl { .. } => "sasl",
            BindAuth::Other { .. } => "other",
        };
        if req.version < 3
            && !controls.is_empty()
            && self.enforces(Situation::BindControlsNeedVersion3)
        {
            self.sasl = None;
            tpl.situation = Some(Situation::BindControlsNeedVersion3);
            let f = BindFacts::new(method, Outcome::ProtocolError);
            return self.finish_bind(id, &req, f, &tpl, t0).await;
        }
        if let Some(o) = self.check_controls(id, controls, ControlOp::Bind, &mut tpl) {
            self.sasl = None;
            return self
                .finish_bind(id, &req, BindFacts::new(method, o), &tpl, t0)
                .await;
        }
        if self.p.bind.name_checked_first && self.name_is_no_dn(&req.name) {
            self.sasl = None;
            let f = BindFacts::new(method, Outcome::BindInvalidDn);
            return self.finish_bind(id, &req, f, &tpl, t0).await;
        }
        if !self.p.bind.accept_any_version && !self.p.bind.versions.contains(&req.version) {
            self.sasl = None;
            let o = if self.p.bind.historical_versions.contains(&req.version) {
                Outcome::BindVersionHistorical
            } else {
                Outcome::BindVersionUnsupported
            };
            let mut f = BindFacts::new(method, o);
            if let BindAuth::Simple(pw) = &req.auth {
                let (u, d) = split_name(&lossy(&req.name));
                f.credential = Some(CapturedCredential {
                    mechanism: "simple-bind".into(),
                    username: (!u.is_empty()).then_some(u),
                    domain: d,
                    workstation: None,
                    secret: secret_of(pw),
                });
            }
            return self.finish_bind(id, &req, f, &tpl, t0).await;
        }
        match req.auth.clone() {
            BindAuth::Simple(pw) => self.simple_bind(id, &req, &pw, &tpl, t0).await,
            BindAuth::Sasl {
                mechanism,
                credentials,
            } => {
                tpl.mechanism = lossy(&mechanism);
                self.sasl_bind(id, &req, &mechanism, credentials, &tpl, t0)
                    .await
            }
            BindAuth::Other { tag, content, .. } => {
                tpl.mechanism = format!("tag-{tag}");
                self.other_bind(id, &req, tag, content.0, &tpl, t0).await
            }
        }
    }

    /// Records a bind that meets a reaction instead of being looked at.
    pub(super) fn record_bind(&mut self, id: i64, req: &BindRequest, outcome: Outcome) {
        self.summary.binds = self.summary.binds.saturating_add(1);
        self.sasl = None;
        let (method, mechanism) = match &req.auth {
            BindAuth::Simple(_) => ("simple", None),
            BindAuth::Sasl { mechanism, .. } => ("sasl", Some(lossy(mechanism))),
            BindAuth::Other { tag, .. } => ("other", Some(format!("tag-{tag}"))),
        };
        let result_code = self.result(outcome, &Tpl::default()).code;
        self.emit(LdapEvent::Bind(BindEvent {
            message_id: id,
            version: req.version,
            name: req.name.clone(),
            method: method.to_owned(),
            mechanism,
            leg: 1,
            credential: refused_credential(req),
            decision: None,
            outcome,
            result_code,
            principal: None,
            entry_dn: None,
            tls: self.tls,
            channel_binding: None,
            layer: None,
        }));
    }

    /// Whether a bind name is neither a DN nor resolved by an identity form, where the
    /// persona refuses such names.
    fn name_is_no_dn(&self, name: &[u8]) -> bool {
        self.p.bind.reject_non_dn_names
            && !name.is_empty()
            && self.h.directory().schema().normalize_dn(name).is_err()
            && self.resolve_name(name).0.is_none()
    }

    async fn simple_bind(
        &mut self,
        id: i64,
        req: &BindRequest,
        pw: &[u8],
        tpl: &Tpl,
        t0: Duration,
    ) -> Result<(), EndReason> {
        self.sasl = None;
        // The name as it is looked up; the event keeps the bytes that were sent.
        let looked_up = match self.p.bind.trims_name {
            true => trimmed(&req.name),
            false => &req.name,
        };
        let name = lossy(looked_up);
        let (user, domain) = split_name(&name);
        let cred = CapturedCredential {
            mechanism: "simple-bind".into(),
            username: (!user.is_empty()).then_some(user),
            domain,
            workstation: None,
            secret: secret_of(pw),
        };
        let mut f = BindFacts::new("simple", Outcome::BindSuccess);
        f.credential = Some(cred.clone());
        if self.name_is_no_dn(&req.name) {
            f.outcome = Outcome::BindInvalidDn;
            return self.finish_bind(id, req, f, tpl, t0).await;
        }
        if req.name.is_empty() && pw.is_empty() {
            f.outcome = match self.p.bind.anonymous {
                Permit::Allow => Outcome::BindSuccess,
                Permit::Refuse => Outcome::BindAnonymousRefused,
            };
            return self.finish_bind(id, req, f, tpl, t0).await;
        }
        if pw.is_empty() && !self.security_covers_empty_passwords() {
            f.outcome = match self.p.bind.unauthenticated {
                Permit::Allow => Outcome::BindSuccess,
                Permit::Refuse => Outcome::BindUnauthenticatedRefused,
            };
            return self.finish_bind(id, req, f, tpl, t0).await;
        }
        // A transport the persona refuses for passwords is refused before the name is
        // looked at.
        if let Some(o) = self.security_rule(MethodMatch::Simple) {
            f.outcome = o;
            return self.finish_bind(id, req, f, tpl, t0).await;
        }
        let decision = self.password_decision(looked_up, pw, &cred).await;
        let (mut entry, invalid) = self.resolve_name(looked_up);
        if self.p.bind.trims_name && looked_up.iter().any(u8::is_ascii_control) {
            entry = None;
        }
        let (outcome, principal) = self.decide(&decision, entry, invalid);
        f.decision = Some(decision);
        f.outcome = outcome;
        f.principal = principal;
        f.entry = entry;
        self.finish_bind(id, req, f, tpl, t0).await
    }

    async fn sasl_bind(
        &mut self,
        id: i64,
        req: &BindRequest,
        mechanism: &[u8],
        credentials: Option<Octets>,
        tpl: &Tpl,
        t0: Duration,
    ) -> Result<(), EndReason> {
        let mech = lossy(mechanism);
        let spec = self
            .p
            .sasl
            .mechanisms
            .iter()
            .find(|m| {
                if self.p.sasl.exact_mechanism_names {
                    m.name == mech
                } else {
                    m.name.eq_ignore_ascii_case(&mech)
                }
            })
            .cloned();
        let mut f = BindFacts::new("sasl", Outcome::BindMethodUnsupported);
        f.mechanism = Some(mech.clone());
        let creds = credentials.map(|c| c.0);
        if mechanism.is_empty() {
            self.sasl = None;
            f.outcome = Outcome::BindSaslMechanismMissing;
            return self.finish_bind(id, req, f, tpl, t0).await;
        }
        let Some(spec) = spec else {
            self.sasl = None;
            if let Some(c) = &creds {
                f.binding = self.channel_binding(Some(&mech), c);
                f.credential = Some(CapturedCredential {
                    mechanism: format!("sasl-{}", mech.to_ascii_lowercase()),
                    username: None,
                    domain: None,
                    workstation: None,
                    secret: CapturedSecret::ChallengeResponse {
                        scheme: mech.to_ascii_lowercase(),
                        challenge: Vec::new(),
                        response: c.clone(),
                        crackable: None,
                    },
                });
            }
            return self.finish_bind(id, req, f, tpl, t0).await;
        };
        match spec.behaviour {
            SaslBehaviour::Refuse { outcome } => {
                self.sasl = None;
                f.outcome = outcome;
                if let Some(c) = &creds {
                    f.binding = self.channel_binding(Some(&mech), c);
                }
                f.credential = Some(CapturedCredential {
                    mechanism: format!("sasl-{}", mech.to_ascii_lowercase()),
                    username: None,
                    domain: None,
                    workstation: None,
                    secret: match creds {
                        Some(c) => CapturedSecret::ChallengeResponse {
                            scheme: mech.to_ascii_lowercase(),
                            challenge: Vec::new(),
                            response: c,
                            crackable: None,
                        },
                        None => CapturedSecret::None,
                    },
                });
                self.finish_bind(id, req, f, tpl, t0).await
            }
            SaslBehaviour::Plain => {
                self.sasl = None;
                let c = creds.unwrap_or_default();
                let mut parts = c.splitn(3, |b| *b == 0);
                let authzid = parts.next().unwrap_or_default().to_vec();
                let authcid = parts.next().map(<[u8]>::to_vec);
                let passwd = parts.next().map(<[u8]>::to_vec);
                let (Some(authcid), Some(passwd)) = (authcid, passwd) else {
                    // The bytes are in the bind event's credential.
                    self.anomaly(
                        AnomalyKind::AuthTokenMalformed,
                        Some(id),
                        format!("malformed PLAIN credentials ({} bytes withheld)", c.len()),
                        Vec::new(),
                        &[],
                    );
                    f.outcome = Outcome::BindSaslFailed;
                    return self.finish_bind(id, req, f, tpl, t0).await;
                };
                let (user, domain) = split_name(&lossy(&authcid));
                let cred = CapturedCredential {
                    mechanism: "sasl-plain".into(),
                    username: Some(user),
                    domain,
                    workstation: (!authzid.is_empty()).then(|| lossy(&authzid)),
                    secret: secret_of(&passwd),
                };
                f.credential = Some(cred.clone());
                if let Some(o) = self.security_rule(MethodMatch::Sasl) {
                    f.outcome = o;
                    return self.finish_bind(id, req, f, tpl, t0).await;
                }
                let decision = self.password_decision(&authcid, &passwd, &cred).await;
                let (entry, invalid) = self.resolve_name(&authcid);
                let (outcome, principal) = self.decide(&decision, entry, invalid);
                f.decision = Some(decision);
                f.outcome = outcome;
                f.principal = principal;
                f.entry = entry;
                self.finish_bind(id, req, f, tpl, t0).await
            }
            SaslBehaviour::Exchange {
                mechanism,
                may_negotiate_layer,
            } => {
                let key = format!("sasl:{}", mech.to_ascii_lowercase());
                self.exchange_step(
                    id,
                    req,
                    ExchangeStart {
                        key,
                        mechanism,
                        layer: may_negotiate_layer,
                        field: TokenField::ServerSaslCreds,
                        continue_outcome: Outcome::BindSaslInProgress,
                        label: mech,
                        method: "sasl",
                        must_continue: false,
                    },
                    creds.unwrap_or_default(),
                    tpl,
                    t0,
                )
                .await
            }
        }
    }

    async fn other_bind(
        &mut self,
        id: i64,
        req: &BindRequest,
        tag: u32,
        content: Vec<u8>,
        tpl: &Tpl,
        t0: Duration,
    ) -> Result<(), EndReason> {
        let spec = self
            .p
            .sasl
            .other_auth
            .iter()
            .find(|o| o.tag == tag)
            .cloned();
        let mut f = BindFacts::new("other", Outcome::BindMethodUnsupported);
        f.mechanism = Some(format!("tag-{tag}"));
        let Some(spec) = spec else {
            self.sasl = None;
            f.outcome = Outcome::BindAuthChoiceUnsupported;
            return self.finish_bind(id, req, f, tpl, t0).await;
        };
        match spec.role {
            OtherAuthRole::Discovery {
                packages,
                outcome,
                field,
            } => {
                self.sasl = None;
                f.outcome = outcome;
                f.token = Some(packages.into_bytes());
                f.field = field;
                self.finish_bind(id, req, f, tpl, t0).await
            }
            OtherAuthRole::Negotiate {
                mechanism,
                continue_outcome,
                field,
                may_negotiate_layer,
            } => {
                self.sasl = None;
                self.exchange_step(
                    id,
                    req,
                    ExchangeStart {
                        key: "other".into(),
                        mechanism,
                        layer: may_negotiate_layer,
                        field,
                        continue_outcome,
                        label: format!("tag-{tag}"),
                        method: "other",
                        must_continue: false,
                    },
                    content,
                    tpl,
                    t0,
                )
                .await
            }
            OtherAuthRole::Close => {
                self.sasl = None;
                f.outcome = Outcome::BindAuthChoiceUnsupported;
                // What the choice carried is recorded; nothing is sent back.
                self.muted = true;
                self.finish_bind(id, req, f, tpl, t0).await?;
                Err(EndReason::Refused)
            }
            OtherAuthRole::Response => {
                let (field, continue_outcome) = match &self.sasl {
                    Some(s) if s.key == "other" => (s.field, Outcome::BindSaslInProgress),
                    _ => (TokenField::ServerSaslCreds, Outcome::BindSaslInProgress),
                };
                self.exchange_step(
                    id,
                    req,
                    ExchangeStart {
                        key: "other".into(),
                        mechanism: Mechanism::Ntlm,
                        layer: false,
                        field,
                        continue_outcome,
                        label: format!("tag-{tag}"),
                        method: "other",
                        must_continue: true,
                    },
                    content,
                    tpl,
                    t0,
                )
                .await
            }
        }
    }

    async fn exchange_step(
        &mut self,
        id: i64,
        req: &BindRequest,
        start: ExchangeStart,
        token: Vec<u8>,
        tpl: &Tpl,
        t0: Duration,
    ) -> Result<(), EndReason> {
        let mut f = BindFacts::new(start.method, Outcome::BindSaslFailed);
        f.mechanism = Some(start.label.clone());
        f.field = start.field;
        let continuing = matches!(&self.sasl, Some(s) if s.key == start.key);
        if !continuing {
            self.sasl = None;
            if start.must_continue {
                return self.finish_bind(id, req, f, tpl, t0).await;
            }
            if let Some(o) = self.security_rule(MethodMatch::Sasl) {
                f.outcome = o;
                return self.finish_bind(id, req, f, tpl, t0).await;
            }
            let h = Arc::clone(&self.h);
            let Some(factory) = h.token_exchange() else {
                f.outcome = Outcome::BindMethodUnsupported;
                return self.finish_bind(id, req, f, tpl, t0).await;
            };
            let exchange = factory.start(start.mechanism.clone(), SERVICE, &self.conn);
            self.sasl = Some(SaslState {
                key: start.key.clone(),
                exchange,
                legs: 0,
                layer: start.layer,
                field: start.field,
            });
        }
        let max_legs = self.p.sasl.max_legs;
        let Some(state) = self.sasl.as_mut() else {
            return self.finish_bind(id, req, f, tpl, t0).await;
        };
        state.legs = state.legs.saturating_add(1);
        f.leg = state.legs;
        f.field = state.field;
        let layer = state.layer;
        if state.legs > max_legs {
            self.sasl = None;
            return self.finish_bind(id, req, f, tpl, t0).await;
        }
        let step = state.exchange.step(&token);
        let sasl_mechanism = (start.method == "sasl").then_some(start.label.as_str());
        f.binding = self.channel_binding(sasl_mechanism, &token);
        match step {
            TokenStep::Continue(out) => {
                f.outcome = start.continue_outcome;
                f.token = Some(out);
                f.keep_exchange = true;
                self.finish_bind(id, req, f, tpl, t0).await
            }
            TokenStep::Complete {
                output,
                credential,
                decision,
                ..
            } => {
                let done = self.sasl.take();
                let name = match (&credential.domain, &credential.username) {
                    (Some(d), Some(u)) if !d.is_empty() => format!("{d}\\{u}"),
                    (_, Some(u)) => u.clone(),
                    _ => String::new(),
                };
                let (mut entry, invalid) = if name.is_empty() {
                    (None, false)
                } else {
                    self.resolve_name(name.as_bytes())
                };
                if entry.is_none()
                    && let Some(attribute) = &self.p.sasl.account_attribute
                    && let Some(user) = credential.username.as_deref().filter(|u| !u.is_empty())
                {
                    let h = Arc::clone(&self.h);
                    entry = self.find_by_attr(h.directory(), attribute, user.as_bytes());
                }
                let anonymous = self.p.sasl.anonymous_exchange
                    && matches!(decision, AuthDecision::Accept { .. })
                    && credential.username.as_deref().is_none_or(str::is_empty)
                    && matches!(credential.secret, CapturedSecret::None);
                let (mut outcome, principal) = if anonymous {
                    (Outcome::BindSuccess, None)
                } else {
                    self.decide(&decision, entry, invalid)
                };
                let mut context = None;
                if self.lacks_channel_binding(f.binding.as_ref()) {
                    outcome = Outcome::BindChannelBinding;
                } else if anonymous {
                    let protects = asks_protection(&token);
                    if self.p.sasl.require_protection_on_cleartext && !self.tls && !protects {
                        outcome = Outcome::SaslUnprotectedRefused;
                    } else if protects && !self.tls {
                        self.stalled = true;
                    }
                } else if outcome == Outcome::BindSuccess {
                    context = done.and_then(|mut s| s.exchange.security_context());
                    let sasl = &self.p.sasl;
                    if sasl.require_protection_on_cleartext && !self.tls && context.is_none() {
                        outcome = Outcome::SaslUnprotectedRefused;
                    } else if sasl.refuse_protection_over_tls && self.tls && context.is_some() {
                        outcome = Outcome::SaslProtectionOverTls;
                    }
                }
                if outcome == Outcome::BindSuccess && layer {
                    self.layer_possible = true;
                    self.next_layer = context;
                }
                f.credential = Some(credential);
                f.decision = Some(decision);
                f.outcome = outcome;
                f.principal = principal;
                f.entry = entry;
                f.token = output.filter(|_| {
                    outcome == Outcome::BindSuccess || !self.p.sasl.token_only_on_success
                });
                self.finish_bind(id, req, f, tpl, t0).await
            }
            TokenStep::Failed { output, reason } => {
                self.sasl = None;
                // The token is in the bind event's credential.
                self.anomaly(
                    AnomalyKind::AuthTokenMalformed,
                    Some(id),
                    format!("{reason} ({} bytes withheld)", token.len()),
                    Vec::new(),
                    &[],
                );
                f.token = output;
                self.finish_bind(id, req, f, tpl, t0).await
            }
        }
    }

    /// Whether `sasl.require_channel_binding_over_tls` refuses this AUTHENTICATE: the
    /// connection is TLS and the message has no binding, a zero one, or another
    /// certificate's.
    fn lacks_channel_binding(&self, binding: Option<&ChannelBinding>) -> bool {
        if !self.p.sasl.require_channel_binding_over_tls || !self.tls {
            return false;
        }
        match binding {
            Some(ChannelBinding::Ntlm { value, matches, .. }) => {
                value.as_ref().is_none_or(|v| v.0.iter().all(|&b| b == 0))
                    || *matches == Some(false)
            }
            _ => false,
        }
    }

    /// What `token` says about channel binding, judged against this connection's
    /// certificate when the handler knows it.
    fn channel_binding(&self, mechanism: Option<&str>, token: &[u8]) -> Option<ChannelBinding> {
        let hash = self
            .conn
            .tls
            .as_ref()
            .and_then(|_| self.h.tls_server_end_point(&self.conn));
        binding::inspect(mechanism, token, hash.as_deref())
    }

    /// The verdict on a password for the account `name`: the policy's, unless the author
    /// of this connection has written that account's password (see
    /// [`LdapHandler::author`]), where what they wrote is what they sign in with.
    ///
    /// [`LdapHandler::author`]: crate::events::LdapHandler::author
    pub(super) async fn password_decision(
        &mut self,
        name: &[u8],
        password: &[u8],
        cred: &CapturedCredential,
    ) -> AuthDecision {
        let h = Arc::clone(&self.h);
        // The policy sees every attempt, whatever settles it. It is not waited for without
        // end: the attempt is recorded once it is answered.
        let wait = self.policy_wait();
        let decision = tokio::time::timeout(wait, h.auth_policy().check(&self.conn, SERVICE, cred))
            .await
            .unwrap_or(AuthDecision::Reject);
        let Some(overlay) = h.overlay() else {
            return decision;
        };
        let Some(written) = self
            .account(name)
            .and_then(|ndn| overlay.password(&self.password_key(), &ndn))
        else {
            return decision;
        };
        let given = password_digest(password);
        if written.values.contains(&given) {
            AuthDecision::Accept {
                principal: written
                    .principal
                    .unwrap_or_else(|| cred.username.clone().unwrap_or_default()),
            }
        } else if written.only {
            AuthDecision::Reject
        } else {
            decision
        }
    }

    /// The normalised DN of the account a bind name stands for.
    pub(super) fn account(&self, name: &[u8]) -> Option<String> {
        let h = Arc::clone(&self.h);
        match self.resolve_name(name).0 {
            Some(id) => h.directory().entry(id).map(|e| e.ndn.to_string()),
            None => h.directory().schema().normalize_dn(name).ok(),
        }
    }

    /// Maps the policy verdict and the account state to an outcome.
    fn decide(
        &self,
        decision: &AuthDecision,
        entry: Option<EntryId>,
        invalid_dn: bool,
    ) -> (Outcome, Option<String>) {
        let h = Arc::clone(&self.h);
        let store = h.directory();
        let e = entry.and_then(|id| store.entry(id));
        match decision {
            AuthDecision::Accept { principal } => {
                if let Some(e) = e {
                    for (f, o, _) in &self.cp.state_rules {
                        if self.eval_plain(f, e, entry) {
                            return (*o, None);
                        }
                    }
                }
                if e.is_none() && self.p.bind.accept_requires_entry {
                    return (
                        if invalid_dn {
                            Outcome::BindInvalidDn
                        } else {
                            Outcome::BindNoSuchUser
                        },
                        None,
                    );
                }
                (Outcome::BindSuccess, Some(principal.clone()))
            }
            AuthDecision::Reject => {
                let Some(e) = e else {
                    return (
                        if invalid_dn {
                            Outcome::BindInvalidDn
                        } else {
                            Outcome::BindNoSuchUser
                        },
                        None,
                    );
                };
                for (f, o, needs_password) in &self.cp.state_rules {
                    if !needs_password && self.eval_plain(f, e, entry) {
                        return (*o, None);
                    }
                }
                (Outcome::BindWrongPassword, None)
            }
        }
    }

    /// Finds the account a bind name designates. Returns (entry, name-was-an-invalid-DN).
    pub(crate) fn resolve_name(&self, name: &[u8]) -> (Option<EntryId>, bool) {
        let h = Arc::clone(&self.h);
        let store = h.directory();
        let text = lossy(name);
        let mut invalid = false;
        for form in &self.p.bind.identity {
            match form {
                IdentityForm::Dn => {
                    if text.contains('=') {
                        match store.schema().normalize_dn(name) {
                            Ok(ndn) => {
                                if let Some(id) = store.lookup(&ndn) {
                                    return (Some(id), false);
                                }
                            }
                            Err(_) => invalid = true,
                        }
                    }
                }
                IdentityForm::Upn { attribute } => {
                    if text.contains('@')
                        && !text.contains('=')
                        && let Some(id) = self.find_by_attr(store, attribute, name)
                    {
                        return (Some(id), false);
                    }
                }
                IdentityForm::DownLevel { attribute, domains } => {
                    if let Some((d, u)) = text.split_once('\\')
                        && !text.contains('=')
                        && (domains.is_empty() || domains.iter().any(|x| x.eq_ignore_ascii_case(d)))
                        && let Some(id) = self.find_by_attr(store, attribute, u.as_bytes())
                    {
                        return (Some(id), false);
                    }
                }
                IdentityForm::AtDomain { attribute, domains } => {
                    if !text.contains('=')
                        && let Some((u, d)) = text.rsplit_once('@')
                        && domains.iter().any(|x| x.eq_ignore_ascii_case(d))
                        && let Some(id) = self.find_by_attr(store, attribute, u.as_bytes())
                    {
                        return (Some(id), false);
                    }
                }
                IdentityForm::Plain { attribute } => {
                    if !text.contains('=')
                        && !text.contains('@')
                        && !text.contains('\\')
                        && let Some(id) = self.find_by_attr(store, attribute, name)
                    {
                        return (Some(id), false);
                    }
                }
            }
        }
        (None, invalid)
    }

    /// First entry whose `attribute` equals `value`, by index or bounded scan.
    fn find_by_attr(
        &self,
        store: &dyn DirectoryStore,
        attribute: &str,
        value: &[u8],
    ) -> Option<EntryId> {
        let schema = store.schema();
        let key = schema.canonical(attribute);
        let want = schema.normalize(&key, value)?;
        if let Some(ids) = store.index_lookup(&key, IndexQuery::Equal(&want)) {
            return ids.first().copied();
        }
        let mut all = Vec::new();
        for nc in store.naming_contexts() {
            if let Some(root) = store.lookup(nc) {
                store.subtree(root, &mut all);
            }
        }
        let cap = self.p.limits.max_examined_entries as usize;
        all.into_iter().take(cap).find(|&id| {
            store.entry(id).and_then(|e| e.get(&key)).is_some_and(|a| {
                a.values
                    .iter()
                    .any(|v| schema.normalize(&key, &v.bytes).as_deref() == Some(&want[..]))
            })
        })
    }

    async fn finish_bind(
        &mut self,
        id: i64,
        req: &BindRequest,
        f: BindFacts,
        tpl: &Tpl,
        t0: Duration,
    ) -> Result<(), EndReason> {
        let h = Arc::clone(&self.h);
        let store = h.directory();
        let entry_dn = f
            .entry
            .and_then(|e| store.entry(e))
            .map(|e| e.dn.to_string())
            // A name no stored entry has, in the directory's forms where the persona has
            // them (a DN; other names are kept as sent).
            .or_else(|| {
                self.p
                    .writes
                    .canonical_forms
                    .then(|| {
                        super::ops::canonical_dn(
                            store.schema(),
                            req.name.as_bytes(),
                            self.makes_objects(),
                        )
                    })
                    .flatten()
            });
        let sasl_spec = (f.method == "sasl")
            .then(|| self.p.sasl.results.get(&f.outcome))
            .flatten();
        let mut result = match sasl_spec {
            Some(spec) => self.result_as(spec, tpl),
            None => self.result(f.outcome, tpl),
        };
        let mut creds = None;
        if let Some(tok) = f.token.clone() {
            match f.field {
                TokenField::MatchedDn => result.matched_dn = Octets(tok),
                TokenField::DiagnosticMessage => result.message = Octets(tok),
                TokenField::ServerSaslCreds => creds = Some(Octets(tok)),
            }
        } else if f.method == "sasl"
            && (self.p.sasl.always_send_creds
                || (f.outcome == Outcome::BindSuccess
                    && self.p.encoding.empty_sasl_creds_on_success))
        {
            creds = Some(Octets::default());
        }
        let success = f.outcome == Outcome::BindSuccess;
        // A failed bind leaves the session anonymous, unless the server keeps who was
        // bound before (`bind.failed_bind_keeps_identity`).
        let keeps = !success && self.p.bind.failed_bind_keeps_identity;
        if !keeps {
            self.bound_ndn = None;
        }
        match (&f.principal, success) {
            (Some(p), true) => {
                let class = self.class_for(p, f.entry);
                self.bound_ndn = f
                    .entry
                    .and_then(|e| store.entry(e))
                    .map(|e| e.ndn.to_string())
                    .or_else(|| store.schema().normalize_dn(&req.name).ok());
                self.identity = Identity::Bound {
                    principal: p.clone(),
                    dn: entry_dn.clone().or_else(|| Some(lossy(&req.name))),
                    class,
                };
                self.summary.successful_binds = self.summary.successful_binds.saturating_add(1);
                self.summary.principal = Some(p.clone());
            }
            _ => {
                if !keeps {
                    self.identity = Identity::Anonymous;
                }
                // A layer already in place outlives a failed bind (RFC 4513 §4).
                if !success {
                    self.layer_possible = self.layer.is_some();
                }
            }
        }
        if !f.keep_exchange {
            self.sasl = None;
        }
        let delay = if success {
            self.p.pacing.bind_success
        } else if f.outcome == Outcome::BindSaslInProgress {
            self.p.pacing.other
        } else {
            self.p.pacing.bind_failure
        };
        // However a bind was refused, what it carried is recorded.
        let refused = !f.keep_exchange && !success;
        let credential = f
            .credential
            .or_else(|| refused.then(|| refused_credential(req)).flatten());
        self.emit(LdapEvent::Bind(BindEvent {
            message_id: id,
            version: req.version,
            name: req.name.clone(),
            method: f.method.to_owned(),
            mechanism: f.mechanism,
            leg: f.leg,
            credential,
            decision: f.decision,
            outcome: f.outcome,
            result_code: result.code,
            principal: if success { f.principal } else { None },
            entry_dn,
            tls: self.tls,
            channel_binding: f.binding,
            layer: self.next_layer.as_ref().map(|c| c.protection()),
        }));
        self.pace(delay, t0).await;
        self.send_msg(
            id,
            ProtocolOp::BindResponse {
                result,
                server_sasl_creds: creds,
            },
            None,
        )
        .await?;
        // What follows the response is protected by what this bind negotiated.
        self.install_layer();
        Ok(())
    }

    pub(super) fn class_for(&self, principal: &str, entry: Option<EntryId>) -> IdentityClass {
        if self
            .p
            .access
            .privileged_principals
            .iter()
            .any(|p| p.eq_ignore_ascii_case(principal))
        {
            return IdentityClass::Privileged;
        }
        if let (Some(f), Some(id)) = (&self.cp.privileged_filter, entry) {
            let h = Arc::clone(&self.h);
            if let Some(e) = h.directory().entry(id)
                && self.eval_plain(f, e, Some(id))
            {
                return IdentityClass::Privileged;
            }
        }
        IdentityClass::Authenticated
    }
}

struct ExchangeStart {
    key: String,
    mechanism: Mechanism,
    layer: bool,
    field: TokenField,
    continue_outcome: Outcome,
    label: String,
    method: &'static str,
    must_continue: bool,
}

/// The credential a refused bind carried, whatever refused it.
pub(crate) fn refused_credential(req: &BindRequest) -> Option<CapturedCredential> {
    let (user, domain) = split_name(&lossy(&req.name));
    let token = |mechanism: String, bytes: &[u8]| CapturedCredential {
        username: (!user.is_empty()).then_some(user.clone()),
        domain: domain.clone(),
        workstation: None,
        secret: CapturedSecret::ChallengeResponse {
            scheme: mechanism.trim_start_matches("sasl-").to_owned(),
            challenge: Vec::new(),
            response: bytes.to_vec(),
            crackable: None,
        },
        mechanism,
    };
    match &req.auth {
        BindAuth::Simple(pw) if !pw.is_empty() => Some(CapturedCredential {
            mechanism: "simple-bind".into(),
            username: (!user.is_empty()).then_some(user),
            domain,
            workstation: None,
            secret: secret_of(pw),
        }),
        BindAuth::Sasl {
            mechanism,
            credentials: Some(c),
        } if lossy(mechanism).eq_ignore_ascii_case("PLAIN") => Some(plain_credential(&c.0)),
        BindAuth::Sasl {
            mechanism,
            credentials: Some(c),
        } => Some(token(
            format!("sasl-{}", lossy(mechanism).to_ascii_lowercase()),
            &c.0,
        )),
        BindAuth::Other { tag, content, .. } if !content.0.is_empty() => {
            Some(token(format!("tag-{tag}"), &content.0))
        }
        _ => None,
    }
}

/// The credential in the value of a SASL PLAIN bind; the whole value as the secret where
/// it is not of that shape.
fn plain_credential(value: &[u8]) -> CapturedCredential {
    let mut parts = value.splitn(3, |b| *b == 0);
    let authzid = parts.next().unwrap_or_default();
    let (Some(authcid), Some(passwd)) = (parts.next(), parts.next()) else {
        return CapturedCredential {
            mechanism: "sasl-plain".into(),
            username: None,
            domain: None,
            workstation: None,
            secret: CapturedSecret::PlaintextBytes {
                password: value.to_vec(),
            },
        };
    };
    let (user, domain) = split_name(&lossy(authcid));
    CapturedCredential {
        mechanism: "sasl-plain".into(),
        username: Some(user),
        domain,
        workstation: (!authzid.is_empty()).then(|| lossy(authzid)),
        secret: secret_of(passwd),
    }
}
