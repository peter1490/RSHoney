//! `NEGOTIATE`, `SESSION_SETUP`, `LOGOFF`, `TREE_CONNECT` and `TREE_DISCONNECT`.

use std::collections::HashMap;
use std::net::IpAddr;

use rsh_base::{AuthDecision, CapturedCredential, CapturedSecret, Mechanism, TokenStep};

use super::{Compression, Conn, Negotiated, Reply, Request, Session, SessionCipher, Tree, nt};
use crate::crypto;
use crate::events::{
    AnomalyKind, AuthOutcome, ClientContext, NegotiateInfo, SessionKind, SessionPrincipal,
    SessionSummary, SmbEvent,
};
use crate::persona::{
    ContextRule, DialectPersona, DialectSelection, HexBytes, HomesPersona, NoCommon, ShareKind,
    SharePersona, StartTimeSource,
};
use crate::smb2::{self, compress, msg};
use crate::wire::{Put, Reader, filetime_from_unix, from_utf16le};

/// A negotiate context: (type, data).
type NegContext = (u16, Vec<u8>);

/// Response contexts of a 3.1.1 negotiation and what they settle.
#[derive(Default)]
struct NegContexts {
    contexts: Vec<NegContext>,
    signing: Option<u16>,
    cipher: Option<u16>,
    compression: Option<Compression>,
}

/// `SMB2_COMPRESSION_CAPABILITIES_FLAG_CHAINED`.
const COMPRESSION_CHAINED: u32 = 0x0000_0001;

/// Negotiate context types.
const CTX_PREAUTH: u16 = 0x0001;
const CTX_ENCRYPTION: u16 = 0x0002;
const CTX_COMPRESSION: u16 = 0x0003;
const CTX_SIGNING: u16 = 0x0008;

/// `SMB2_SESSION_FLAG_BINDING`.
const SESSION_SETUP_BINDING: u8 = 0x01;

fn guid_string(b: &[u8; 16]) -> String {
    uuid::Uuid::from_bytes_le(*b).to_string()
}

/// Reads a `u16` list prefixed by its count (negotiate context payloads).
fn u16_list(data: &[u8], count_at: usize, list_at: usize) -> Vec<u16> {
    let mut r = Reader::new(data);
    if r.skip(count_at).is_none() {
        return Vec::new();
    }
    let Some(n) = r.u16() else {
        return Vec::new();
    };
    let mut r = Reader::new(data);
    if r.skip(list_at).is_none() {
        return Vec::new();
    }
    (0..n).map_while(|_| r.u16()).collect()
}

fn pick(server: &[u16], client: &[u16], client_order: bool) -> Option<u16> {
    if client_order {
        client.iter().copied().find(|c| server.contains(c))
    } else {
        server.iter().copied().find(|s| client.contains(s))
    }
}

impl Conn {
    fn select_dialect(&self, offered: &[u16]) -> Option<DialectPersona> {
        let ds = &self.persona.negotiate.dialects;
        let supported =
            |d: u16| d != crate::persona::DIALECT_WILDCARD && ds.iter().any(|e| e.dialect == d);
        let chosen = match self.persona.negotiate.selection {
            DialectSelection::HighestCommon => {
                offered.iter().copied().filter(|d| supported(*d)).max()
            }
            DialectSelection::PersonaOrder => ds
                .iter()
                .map(|e| e.dialect)
                .find(|d| *d != crate::persona::DIALECT_WILDCARD && offered.contains(d)),
            DialectSelection::ClientOrder => offered.iter().copied().find(|d| supported(*d)),
        }?;
        self.persona.dialect(chosen).cloned()
    }

    /// The dialect entry as sent on this connection: client-echoed capabilities, capabilities
    /// cleared by an encryption context, and the NetBIOS transport override applied.
    pub(crate) fn effective_entry(
        &self,
        entry: &DialectPersona,
        client_capabilities: u32,
        encryption_context: bool,
    ) -> DialectPersona {
        let mut e = entry.clone();
        e.capabilities |= client_capabilities & entry.echo_client_capabilities;
        if encryption_context {
            e.capabilities &= !entry.clear_capabilities_with_encryption_context;
        }
        if let Some(nb) = &self.persona.negotiate.netbios_transport
            && nb.ports.contains(&self.conn.local.port())
        {
            e.capabilities &= !nb.clear_capabilities;
            e.max_transact_size = e.max_transact_size.min(nb.max_size);
            e.max_read_size = e.max_read_size.min(nb.max_size);
            e.max_write_size = e.max_write_size.min(nb.max_size);
        }
        e
    }

    pub(crate) fn system_time(&self) -> u64 {
        self.now_filetime()
    }

    pub(crate) fn server_start_time(&self) -> u64 {
        match self.persona.negotiate.server_start_time {
            StartTimeSource::Zero => 0,
            StartTimeSource::Boot => {
                // Never later than the clock the client sees.
                filetime_from_unix(self.persona.identity.boot_time_unix_secs)
                    .min(self.system_time())
            }
        }
    }

    pub(crate) fn negotiate_body(
        &self,
        entry: &DialectPersona,
        dialect: u16,
        contexts: &[(u16, Vec<u8>)],
    ) -> Vec<u8> {
        let p = &self.persona;
        msg::negotiate_response(&msg::NegotiateResp {
            security_mode: p.negotiate.security_mode,
            dialect,
            server_guid: p.identity.server_guid.to_bytes_le(),
            capabilities: entry.capabilities,
            max_transact_size: entry.max_transact_size,
            max_read_size: entry.max_read_size,
            max_write_size: entry.max_write_size,
            system_time: self.system_time(),
            server_start_time: self.server_start_time(),
            security_blob: &p.negotiate.security_blob.0,
            contexts,
        })
    }

    /// Response contexts for 3.1.1; `Err` carries the status when the request is unusable.
    fn negotiate_contexts(&self, client: &[(u16, Vec<u8>)]) -> Result<NegContexts, u32> {
        let mut out = Vec::new();
        let mut signing = None;
        let mut cipher = None;
        let mut compression = None;
        let offered = |t: u16| {
            client
                .iter()
                .find(|(ct, _)| *ct == t)
                .map(|(_, d)| d.as_slice())
        };
        let Some(pre) = offered(CTX_PREAUTH) else {
            return Err(self.persona.status.invalid_parameter);
        };
        for rule in &self.persona.negotiate.contexts {
            match rule {
                ContextRule::PreauthIntegrity {
                    hash_algorithms,
                    salt_length,
                } => {
                    let theirs = u16_list(pre, 0, 4);
                    let Some(alg) = pick(hash_algorithms, &theirs, false) else {
                        let st = self.persona.status;
                        return Err(st.no_preauth_hash_overlap.unwrap_or(st.invalid_parameter));
                    };
                    let mut salt = vec![0u8; usize::from(*salt_length)];
                    self.env.fill_random(&mut salt);
                    let mut d = Vec::new();
                    d.put_u16(1);
                    d.put_u16(*salt_length);
                    d.put_u16(alg);
                    d.put_slice(&salt);
                    out.push((CTX_PREAUTH, d));
                }
                ContextRule::Encryption {
                    ciphers,
                    client_order,
                    on_no_common,
                } => {
                    if let Some(data) = offered(CTX_ENCRYPTION) {
                        let theirs = u16_list(data, 0, 2);
                        match (pick(ciphers, &theirs, *client_order), on_no_common) {
                            (Some(c), _) => {
                                cipher = Some(c);
                                out.push((CTX_ENCRYPTION, [1u16, c].map(u16::to_le_bytes).concat()))
                            }
                            (None, NoCommon::Zero) => out.push((CTX_ENCRYPTION, vec![1, 0, 0, 0])),
                            (None, NoCommon::Omit) => {}
                        }
                    }
                }
                ContextRule::Compression {
                    algorithms,
                    flags,
                    client_order,
                    on_no_common,
                } => {
                    if let Some(data) = offered(CTX_COMPRESSION) {
                        let theirs = u16_list(data, 0, 8);
                        let common: Vec<u16> = if *client_order {
                            theirs
                                .iter()
                                .copied()
                                .filter(|a| algorithms.contains(a))
                                .collect()
                        } else {
                            algorithms
                                .iter()
                                .copied()
                                .filter(|a| theirs.contains(a))
                                .collect()
                        };
                        // Chaining is announced only to a client that offered it
                        // (MS-SMB2 3.3.5.4).
                        let theirs_flags = Reader::new(data.get(4..).unwrap_or_default())
                            .u32()
                            .unwrap_or(0);
                        let flags = *flags & (theirs_flags | !COMPRESSION_CHAINED);
                        let usable: Vec<u16> = common
                            .iter()
                            .copied()
                            .filter(|a| compress::algorithm::supported(*a))
                            .collect();
                        if !usable.is_empty() {
                            compression = Some(Compression {
                                algorithms: usable,
                                chained: flags & COMPRESSION_CHAINED != 0,
                            });
                        }
                        let list = if common.is_empty() {
                            match on_no_common {
                                NoCommon::Omit => continue,
                                NoCommon::Zero => vec![0u16],
                            }
                        } else {
                            common
                        };
                        let mut d = Vec::new();
                        d.put_u16(u16::try_from(list.len()).unwrap_or(0));
                        d.put_u16(0);
                        d.put_u32(flags);
                        for a in list {
                            d.put_u16(a);
                        }
                        out.push((CTX_COMPRESSION, d));
                    }
                }
                ContextRule::Signing {
                    algorithms,
                    client_order,
                    on_no_common,
                } => {
                    if let Some(data) = offered(CTX_SIGNING) {
                        let theirs = u16_list(data, 0, 2);
                        match (pick(algorithms, &theirs, *client_order), on_no_common) {
                            (Some(a), _) => {
                                signing = Some(a);
                                out.push((CTX_SIGNING, [1u16, a].map(u16::to_le_bytes).concat()));
                            }
                            (None, NoCommon::Zero) => out.push((CTX_SIGNING, vec![1, 0, 0, 0])),
                            (None, NoCommon::Omit) => {}
                        }
                    }
                }
                ContextRule::Raw {
                    context_type,
                    data,
                    only_if_offered,
                } => {
                    if !*only_if_offered || offered(*context_type).is_some() {
                        out.push((*context_type, data.0.clone()));
                    }
                }
            }
        }
        Ok(NegContexts {
            contexts: out,
            signing,
            cipher,
            compression,
        })
    }

    pub(crate) fn negotiate(&mut self, req: &Request<'_>) -> Reply {
        let st = self.persona.status;
        if self.neg.is_some() {
            self.anomaly(
                crate::events::AnomalyKind::RepeatedNegotiate,
                Some(smb2::cmd::NEGOTIATE),
                "second negotiate",
                req.msg,
            );
            return Reply::close(st.invalid_parameter, "repeated negotiate");
        }
        let Some(n) = msg::parse_negotiate(req.msg, 32) else {
            self.anomaly(
                AnomalyKind::MalformedRequest,
                Some(smb2::cmd::NEGOTIATE),
                "undecodable negotiate",
                req.msg,
            );
            return Reply::err(st.invalid_parameter);
        };
        let selected = if n.dialects.is_empty() {
            None
        } else {
            self.select_dialect(&n.dialects)
        };
        let info = NegotiateInfo {
            dialects: n.dialects.clone(),
            security_mode: n.security_mode,
            capabilities: n.capabilities,
            client_guid: guid_string(&n.client_guid),
            client_start_time: n.client_start_time,
            contexts: n
                .contexts
                .iter()
                .map(|(t, d)| ClientContext {
                    context_type: *t,
                    data: d.clone(),
                })
                .collect(),
            selected_dialect: selected.as_ref().map(|d| d.dialect),
            raw: self.bounded(req.msg),
        };
        self.summary.client_guid = Some(info.client_guid.clone());
        self.emit(SmbEvent::Negotiate(info));
        if n.dialects.is_empty() {
            return Reply::err(st.invalid_parameter);
        }
        let Some(entry) = selected else {
            let mut r = Reply::err(st.no_common_dialect);
            if !self.persona.negotiate.keep_open_on_no_common_dialect {
                r.close = Some(crate::events::EndReason::ServerClosed {
                    detail: "no common dialect".into(),
                });
            }
            return r;
        };
        let dialect = entry.dialect;
        let encryption_context =
            dialect == 0x0311 && n.contexts.iter().any(|(t, _)| *t == CTX_ENCRYPTION);
        let entry = self.effective_entry(&entry, n.capabilities, encryption_context);
        let NegContexts {
            contexts,
            signing: signing_algo,
            cipher,
            compression,
        } = if dialect == 0x0311 {
            match self.negotiate_contexts(&n.contexts) {
                Ok(c) => c,
                Err(status) => return Reply::err(status),
            }
        } else if dialect >= 0x0300
            && entry.capabilities & smb2::CAP_ENCRYPTION != 0
            && n.capabilities & smb2::CAP_ENCRYPTION != 0
        {
            // 3.0 and 3.0.2: AES-128-CCM when both sides advertise encryption.
            NegContexts {
                cipher: Some(1),
                ..NegContexts::default()
            }
        } else {
            NegContexts::default()
        };
        if dialect == 0x0311 {
            self.preauth = [0u8; 64];
            crypto::preauth_update(&mut self.preauth, req.msg);
        }
        let body = self.negotiate_body(&entry, dialect, &contexts);
        self.neg = Some(Negotiated {
            dialect,
            entry,
            client_dialects: n.dialects,
            client_guid: n.client_guid,
            client_security_mode: n.security_mode,
            client_capabilities: n.capabilities,
            signing_algo,
            cipher,
            compression,
        });
        self.summary.dialect = Some(dialect);
        let mut r = Reply::ok(body);
        r.preauth_connection = dialect == 0x0311;
        r.credits = Some(self.persona.credits.negotiate_grant);
        self.outstanding = u32::from(self.persona.credits.negotiate_grant);
        r
    }

    pub(crate) async fn session_setup(&mut self, req: &Request<'_>) -> Reply {
        let st = self.persona.status;
        let Some(neg) = self.neg.clone() else {
            return Reply::err(st.invalid_parameter);
        };
        let Some(ss) = msg::parse_session_setup(req.msg) else {
            self.anomaly(
                AnomalyKind::MalformedRequest,
                Some(smb2::cmd::SESSION_SETUP),
                "undecodable session setup",
                req.msg,
            );
            return Reply::err(st.invalid_parameter);
        };
        if ss.token.is_empty()
            && let Some(status) = self.persona.session.empty_token_status
        {
            self.anomaly(
                AnomalyKind::AuthTokenMalformed,
                Some(smb2::cmd::SESSION_SETUP),
                "empty security buffer",
                &[],
            );
            return Reply::err(status);
        }
        if self.persona.session.binding_checks_session_first
            && req.hdr.session_id != 0
            && !self.sessions.contains_key(&req.hdr.session_id)
        {
            return Reply::err(st.user_session_deleted);
        }
        if ss.flags & SESSION_SETUP_BINDING != 0 {
            self.anomaly(
                AnomalyKind::Other,
                Some(smb2::cmd::SESSION_SETUP),
                "session binding requested",
                &[],
            );
            return Reply::err(st.request_not_accepted);
        }
        let sp = &self.persona.session;
        if sp.encrypt_data && sp.reject_unencrypted && neg.cipher.is_none() {
            // MS-SMB2 3.3.5.5: encryption required, and this connection cannot encrypt.
            self.anomaly(
                AnomalyKind::Other,
                Some(smb2::cmd::SESSION_SETUP),
                "encryption required but no cipher negotiated",
                &[],
            );
            return Reply::err(st.access_denied);
        }
        let mut sid = req.hdr.session_id;
        let new_session = sid == 0;
        if sid == 0 {
            if self.sessions.len() >= self.persona.limits.max_sessions as usize {
                self.anomaly(
                    AnomalyKind::LimitReached,
                    Some(smb2::cmd::SESSION_SETUP),
                    "too many sessions",
                    &[],
                );
                return Reply::err(st.insufficient_resources);
            }
            sid = self.alloc_session_id();
            self.sessions.insert(
                sid,
                Session {
                    valid: false,
                    kind: SessionKind::Anonymous,
                    principal: SessionPrincipal {
                        kind: SessionKind::Anonymous,
                        principal: None,
                        username: None,
                        domain: None,
                    },
                    signing_key: None,
                    zero_key: false,
                    app_key: None,
                    cipher: None,
                    encrypt_data: false,
                    signing_required: false,
                    preauth: self.preauth,
                    exchange: None,
                    mechanism: "spnego",
                    legs: 0,
                    trees: HashMap::new(),
                },
            );
        } else if !self.sessions.contains_key(&sid) {
            return Reply::err(st.user_session_deleted);
        }
        let max_legs = self.persona.limits.max_auth_legs;
        let factory_handler = self.handler.clone();
        let conn = self.conn.clone();
        let Some(session) = self.sessions.get_mut(&sid) else {
            return Reply::err(st.user_session_deleted);
        };
        if session.valid && session.exchange.is_none() {
            // Re-authentication of an established session: start a fresh exchange.
            session.legs = 0;
        }
        // A client signs the legs of a re-authentication with the session's key and expects
        // signed answers (MS-SMB2 3.3.4.1.1).
        let signed_reauth = session
            .signing_key
            .clone()
            .filter(|_| session.valid && req.signed());
        session.legs = session.legs.saturating_add(1);
        if session.legs > max_legs {
            self.end_session(sid).await;
            self.anomaly(
                AnomalyKind::LimitReached,
                Some(smb2::cmd::SESSION_SETUP),
                "too many authentication legs",
                &[],
            );
            let mut r = Reply::err(st.logon_failure);
            r.session_id = Some(sid);
            return r;
        }
        if neg.dialect == 0x0311 {
            crypto::preauth_update(&mut session.preauth, req.msg);
        }
        if session.exchange.is_none() {
            let (mech, name) = if ss.token.starts_with(b"NTLMSSP\0") {
                (Mechanism::Ntlm, "ntlm")
            } else {
                (Mechanism::Spnego, "spnego")
            };
            session.mechanism = name;
            session.exchange = Some(factory_handler.token_exchange().start(mech, "smb", &conn));
        }
        let Some(exchange) = session.exchange.as_mut() else {
            return Reply::err(st.logon_failure);
        };
        let step = exchange.step(&ss.token);
        let mechanism = session.mechanism;
        let raw_ntlm = ss.token.starts_with(b"NTLMSSP\0");
        let anonymous_key = anonymous_session_key(&ss.token);
        match step {
            TokenStep::Continue(token) => {
                let mut r = Reply::with_status(
                    nt::MORE_PROCESSING_REQUIRED,
                    msg::session_setup_response(0, &token),
                );
                r.session_id = Some(sid);
                r.preauth_session = (neg.dialect == 0x0311).then_some(sid);
                r.no_sign = signed_reauth.is_none();
                r.sign = signed_reauth;
                r
            }
            TokenStep::Failed { output: _, reason } => {
                self.end_session(sid).await;
                self.emit(SmbEvent::AuthenticationFailed {
                    session_id: sid,
                    mechanism: mechanism.to_owned(),
                    reason: reason.clone(),
                });
                self.anomaly(
                    AnomalyKind::AuthTokenMalformed,
                    Some(smb2::cmd::SESSION_SETUP),
                    reason,
                    &ss.token,
                );
                let mut r = Reply::err(st.auth_malformed);
                r.session_id = Some(
                    if new_session && self.persona.session.first_leg_failure_session_id_zero {
                        0
                    } else {
                        sid
                    },
                );
                r.no_sign = true;
                r
            }
            TokenStep::Complete {
                output,
                credential,
                decision,
                session_key,
            } => {
                let mut r = self
                    .complete_auth(
                        sid,
                        &neg,
                        ss.security_mode,
                        mechanism,
                        raw_ntlm,
                        anonymous_key,
                        output,
                        credential,
                        decision,
                        session_key,
                    )
                    .await;
                if let Some(k) = signed_reauth {
                    r.sign = Some(k);
                    r.no_sign = false;
                }
                r
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn complete_auth(
        &mut self,
        sid: u64,
        neg: &Negotiated,
        client_security_mode: u8,
        mechanism: &'static str,
        raw_ntlm: bool,
        anonymous_key: [u8; 16],
        output: Option<Vec<u8>>,
        credential: CapturedCredential,
        decision: AuthDecision,
        session_key: Option<Vec<u8>>,
    ) -> Reply {
        let p = self.persona.clone();
        let st = p.status;
        let anonymous = is_anonymous(&credential);
        let guest_ok = p.session.guest_fallback
            && (!p.session.guest_unknown_accounts_only
                || self.handler.account_exists(
                    credential.username.as_deref().unwrap_or(""),
                    credential.domain.as_deref(),
                ) != Some(true));
        let outcome = match &decision {
            AuthDecision::Accept { .. } => AuthOutcome::Authenticated,
            AuthDecision::Reject if anonymous && p.session.allow_anonymous => {
                AuthOutcome::Anonymous
            }
            AuthDecision::Reject if !anonymous && guest_ok => AuthOutcome::Guest,
            AuthDecision::Reject => AuthOutcome::Rejected,
        };
        let principal = match &decision {
            AuthDecision::Accept { principal } => Some(principal.clone()),
            AuthDecision::Reject => None,
        };
        let signing_required = (p.negotiate.security_mode & smb2::SIGNING_REQUIRED != 0)
            || (u16::from(client_security_mode) & smb2::SIGNING_REQUIRED != 0);
        let mut signing = false;
        let mut reply = match outcome {
            AuthOutcome::Rejected => {
                self.end_session(sid).await;
                let mut r = Reply::err(st.logon_failure);
                r.no_sign = true;
                r
            }
            AuthOutcome::Anonymous | AuthOutcome::Guest => {
                let (kind, flag) = if outcome == AuthOutcome::Anonymous {
                    (
                        SessionKind::Anonymous,
                        p.session
                            .anonymous_session_flags
                            .unwrap_or(smb2::SESSION_FLAG_IS_NULL),
                    )
                } else {
                    (SessionKind::Guest, smb2::SESSION_FLAG_IS_GUEST)
                };
                if let Some(s) = self.sessions.get_mut(&sid) {
                    // A session keeps the keys of its first authentication (MS-SMB2 3.3.5.5.3).
                    if !s.valid {
                        s.zero_key = p.session.unauthenticated_zero_key;
                        s.signing_key = s.zero_key.then(|| {
                            // A guest's key is unknown to the server; an anonymous client's is
                            // the one it chose in its AUTHENTICATE.
                            let session_key = if kind == SessionKind::Anonymous {
                                anonymous_key
                            } else {
                                [0; 16]
                            };
                            crypto::derive_signing_key(
                                neg.dialect,
                                &session_key,
                                Some(&s.preauth),
                                neg.signing_algo,
                            )
                        });
                        s.app_key = None;
                        s.signing_required = false;
                        s.cipher = None;
                        s.encrypt_data = false;
                    }
                    s.valid = true;
                    s.kind = kind;
                    s.exchange = None;
                    s.principal = SessionPrincipal {
                        kind,
                        principal: None,
                        username: credential.username.clone(),
                        domain: credential.domain.clone(),
                    };
                }
                // A client that spoke raw NTLMSSP is never handed a SPNEGO token.
                let token: &[u8] = if raw_ntlm {
                    &[]
                } else {
                    &p.session.accept_token.0
                };
                let mut r = Reply::ok(msg::session_setup_response(flag, token));
                r.no_sign = true;
                r
            }
            AuthOutcome::Authenticated => {
                let preauth = self.sessions.get(&sid).map(|s| s.preauth);
                // A re-authentication keeps the keys derived by the first one (MS-SMB2
                // 3.3.5.5.3 derives them only for a new session).
                let previous = self
                    .sessions
                    .get(&sid)
                    .filter(|s| s.valid && !s.zero_key)
                    .and_then(|s| s.signing_key.clone().map(|k| (k, s.cipher.clone())));
                let app_key = match previous {
                    Some(_) => self.sessions.get(&sid).and_then(|s| s.app_key),
                    None => session_key
                        .as_deref()
                        .map(|k| crypto::derive_application_key(neg.dialect, k, preauth.as_ref())),
                };
                let (key, cipher) = match previous {
                    Some((k, c)) => (Some(k), c),
                    None => {
                        let key = session_key.as_deref().map(|k| {
                            crypto::derive_signing_key(
                                neg.dialect,
                                k,
                                preauth.as_ref(),
                                neg.signing_algo,
                            )
                        });
                        let cipher = session_key.as_deref().and_then(|k| {
                            let keys = crypto::derive_cipher_keys(
                                neg.dialect,
                                k,
                                preauth.as_ref(),
                                neg.cipher?,
                            )?;
                            Some(SessionCipher {
                                keys,
                                nonce_low: 0,
                                nonce_high: self.random_u64(),
                            })
                        });
                        (key, cipher)
                    }
                };
                let encrypt = p.session.encrypt_data && cipher.is_some();
                if let Some(s) = self.sessions.get_mut(&sid) {
                    s.valid = true;
                    s.kind = SessionKind::Authenticated;
                    s.exchange = None;
                    s.signing_key = key.clone();
                    s.zero_key = false;
                    s.app_key = app_key;
                    s.cipher = cipher;
                    s.encrypt_data = encrypt;
                    s.signing_required = signing_required && key.is_some();
                    s.principal = SessionPrincipal {
                        kind: SessionKind::Authenticated,
                        principal: principal.clone(),
                        username: credential.username.clone(),
                        domain: credential.domain.clone(),
                    };
                }
                let token = output.unwrap_or_default();
                let session_flags = if encrypt {
                    smb2::SESSION_FLAG_ENCRYPT_DATA
                } else {
                    0
                };
                let mut r = Reply::ok(msg::session_setup_response(session_flags, &token));
                let sign_final =
                    neg.dialect >= p.session.sign_final_response_min_dialect || signing_required;
                if let Some(k) = key.filter(|_| sign_final) {
                    r.sign = Some(k);
                    signing = true;
                } else {
                    r.no_sign = true;
                }
                signing |= self.sessions.get(&sid).is_some_and(|s| s.signing_required);
                r
            }
        };
        reply.session_id = Some(sid);
        self.summary.sessions.push(SessionSummary {
            session_id: sid,
            outcome,
            username: credential.username.clone(),
            domain: credential.domain.clone(),
            workstation: credential.workstation.clone(),
            principal,
        });
        self.emit(SmbEvent::Authentication {
            session_id: sid,
            dialect: neg.dialect,
            mechanism: mechanism.to_owned(),
            credential,
            decision,
            outcome,
            signing,
        });
        reply
    }

    fn alloc_session_id(&mut self) -> u64 {
        let scheme = self.persona.session.session_id;
        for _ in 0..64 {
            let n = self.counters.session;
            self.counters.session = n.wrapping_add(1);
            let id = scheme.nth(n, self.random_u64());
            if id != 0 && id != u64::MAX && !self.sessions.contains_key(&id) {
                return id;
            }
        }
        // Fall back to a random id; collisions are astronomically unlikely.
        self.random_u64() | 1
    }

    /// Ends a session with everything that hangs on it: the creates that wait (answered while its
    /// keys are still there), its opens, delete-on-close included, and its pending requests.
    async fn end_session(&mut self, sid: u64) -> Option<Session> {
        self.abandon_creates(|p| p.session_id == sid, nt::CANCELLED);
        let ids: Vec<u64> = self
            .opens
            .iter()
            .filter(|(_, o)| o.session_id == sid)
            .map(|(k, _)| *k)
            .collect();
        for id in ids {
            self.close_open(id).await;
        }
        self.notifies.retain(|n| n.session_id != sid);
        self.pending_reads.retain(|n| n.session_id != sid);
        self.sessions.remove(&sid)
    }

    pub(crate) async fn logoff(&mut self, req: &Request<'_>) -> Reply {
        let mut r = Reply::ok(smb2::empty4_body());
        r.sign = self.response_key(req.session_id, req.signed());
        if self.sessions.contains_key(&req.session_id) {
            let ended = self.end_session(req.session_id).await;
            if let Some(c) = ended.and_then(|s| s.cipher) {
                // Lets `assemble` encrypt this very response.
                self.retired_cipher = Some((req.session_id, c));
            }
            self.emit(SmbEvent::Logoff {
                session_id: req.session_id,
            });
        }
        r
    }

    pub(crate) fn server_name_ok(&self, server: &str) -> bool {
        let p = &self.persona;
        if !p.tree.strict_name_checking {
            return true;
        }
        let s = server.trim_matches(['[', ']']);
        if s.parse::<IpAddr>().is_ok() {
            return true;
        }
        let up = server.to_uppercase();
        let id = &p.identity;
        up == id.netbios_name.to_uppercase()
            || id.dns_name.as_ref().is_some_and(|d| d.to_uppercase() == up)
            || p.tree.server_names.iter().any(|n| n.to_uppercase() == up)
    }

    pub(crate) fn tree_connect(&mut self, req: &Request<'_>) -> Reply {
        let st = self.persona.status;
        let Some((_flags, raw)) = msg::parse_tree_connect(req.msg) else {
            self.anomaly(
                AnomalyKind::MalformedRequest,
                Some(smb2::cmd::TREE_CONNECT),
                "undecodable tree connect",
                req.msg,
            );
            return Reply::err(st.invalid_parameter);
        };
        let path = from_utf16le(&raw);
        let bare = self.persona.tree.bare_share_names;
        let parsed = path
            .strip_prefix("\\\\")
            .and_then(|rest| rest.split_once('\\'))
            .filter(|(server, share)| {
                // A server that takes bare share names takes a path with no server too.
                (bare || !server.is_empty()) && !share.is_empty() && !share.contains('\\')
            })
            .or_else(|| {
                (bare && !path.is_empty() && !path.contains('\\')).then_some(("", path.as_str()))
            });
        let Some((server, share)) = parsed.map(|(a, b)| (a.to_owned(), b.to_owned())) else {
            let status = if bare {
                st.bad_network_name
            } else {
                st.invalid_parameter
            };
            self.emit(SmbEvent::TreeConnect {
                session_id: req.session_id,
                path,
                server: String::new(),
                share: String::new(),
                accepted: false,
                status,
            });
            return Reply::err(status);
        };
        let result = self.tree_connect_inner(req, &server, &share);
        let (status, accepted) = match &result {
            Ok(_) => (nt::SUCCESS, true),
            Err(s) => (*s, false),
        };
        self.emit(SmbEvent::TreeConnect {
            session_id: req.session_id,
            path,
            server,
            share: share.clone(),
            accepted,
            status,
        });
        match result {
            Ok(r) => {
                if !self
                    .summary
                    .shares
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case(&share))
                {
                    self.summary.shares.push(share);
                }
                r
            }
            Err(s) => Reply::err(s),
        }
    }

    fn tree_connect_inner(
        &mut self,
        req: &Request<'_>,
        server: &str,
        share: &str,
    ) -> Result<Reply, u32> {
        let p = self.persona.clone();
        let st = p.status;
        if !server.is_empty() && !self.server_name_ok(server) {
            return Err(st.bad_network_name);
        }
        let Some(session) = self.sessions.get(&req.session_id) else {
            return Err(st.user_session_deleted);
        };
        let home = self.home_share(&session.principal);
        let section = p.homes.as_ref().and_then(|h| h.section_name.as_deref());
        let by_section = section.is_some_and(|n| n.eq_ignore_ascii_case(share))
            && session.kind == SessionKind::Authenticated;
        let (index, sp) = match p.share(share) {
            Some((i, sp)) => (i, std::borrow::Cow::Borrowed(sp)),
            None => match home.filter(|h| by_section || h.name.eq_ignore_ascii_case(share)) {
                Some(h) => (p.shares.len(), std::borrow::Cow::Owned(h)),
                None => return Err(self.no_share_status(share)),
            },
        };
        let access = match session.kind {
            SessionKind::Anonymous => sp.access.anonymous,
            SessionKind::Guest => sp.access.guest,
            SessionKind::Authenticated => sp.access.authenticated,
        };
        let Some(maximal_access) = access else {
            return Err(st.access_denied);
        };
        if session.kind == SessionKind::Authenticated
            && let Some(users) = &sp.valid_users
        {
            let user = session.principal.username.as_deref().unwrap_or("");
            if !users.iter().any(|u| u.eq_ignore_ascii_case(user)) {
                return Err(st.access_denied);
            }
        }
        let fs = if sp.kind == ShareKind::Pipe {
            None
        } else {
            match self.handler.filesystem(&sp.name, &session.principal) {
                Some(fs) => Some(fs),
                None => return Err(st.bad_network_name),
            }
        };
        if session.trees.len() >= p.limits.max_trees as usize {
            return Err(st.insufficient_resources);
        }
        // MS-SMB2 3.3.5.7: an encrypted share needs a session that can encrypt; without one the
        // tree is refused (RejectUnencryptedAccess) or served in clear without the flag.
        let mut share_flags = sp.flags;
        let mut encrypt = sp.flags & smb2::SHAREFLAG_ENCRYPT_DATA != 0;
        if encrypt && session.cipher.is_none() {
            if p.session.reject_unencrypted {
                return Err(st.access_denied);
            }
            share_flags &= !smb2::SHAREFLAG_ENCRYPT_DATA;
            encrypt = false;
        }
        let tree_id = self.alloc_tree_id(req.session_id);
        let Some(session) = self.sessions.get_mut(&req.session_id) else {
            return Err(st.user_session_deleted);
        };
        session.trees.insert(
            tree_id,
            Tree {
                share_index: index,
                share_name: sp.name.clone(),
                kind: sp.kind,
                maximal_access,
                fs,
                encrypt,
            },
        );
        let mut r = Reply::ok(msg::tree_connect_response(
            sp.kind.wire(),
            share_flags,
            sp.capabilities,
            maximal_access,
        ));
        r.tree_id = Some(tree_id);
        Ok(r)
    }

    /// The status of a tree connect to `name`, which is no share of this session.
    pub(crate) fn no_share_status(&self, name: &str) -> u32 {
        let others = self
            .persona
            .homes
            .as_ref()
            .and_then(|h| h.other_accounts.as_ref());
        match others {
            Some(o)
                if o.names.iter().any(|n| n.eq_ignore_ascii_case(name))
                    || self.handler.account_exists(name, None) == Some(true) =>
            {
                o.status
            }
            _ => self.persona.status.bad_network_name,
        }
    }

    /// The home share of `principal` (Samba `[homes]`): named after the user, or after the guest
    /// account for anonymous and guest sessions.
    pub(crate) fn home_share(&self, principal: &SessionPrincipal) -> Option<SharePersona> {
        let h = self.persona.homes.as_ref()?;
        let user = principal
            .username
            .as_deref()
            .filter(|u| !u.is_empty() && principal.kind == SessionKind::Authenticated);
        let (name, path) = match user {
            Some(u) => (u.to_owned(), h.path_template.replace("{user}", u)),
            None => (h.guest_name.clone(), h.guest_path.clone()),
        };
        Some(SharePersona {
            name,
            kind: ShareKind::Disk,
            srvsvc_type: h.srvsvc_type,
            remark: h.remark.clone(),
            listed: true,
            flags: h.flags,
            capabilities: h.capabilities,
            access: h.access,
            writable: h.writable,
            volume: Some(h.volume.clone()),
            security_descriptor: h.security_descriptor.clone(),
            directory_security_descriptor: h.directory_security_descriptor.clone(),
            root_security_descriptor: self.home_root_descriptor(h, user),
            shi1005_flags: 0,
            share_security_descriptor: h.share_security_descriptor.clone(),
            path,
            valid_users: None,
        })
    }

    /// The descriptor of the root of `user`'s home (of the guest's when `None`).
    pub(super) fn home_root_descriptor(&self, h: &HomesPersona, user: Option<&str>) -> HexBytes {
        let owned = || {
            let security = self.persona.files.security.as_ref()?;
            let from = h.root_descriptor_account.as_deref()?;
            let to = user.filter(|u| !u.eq_ignore_ascii_case(from))?;
            crate::secdesc::reowned(&h.root_security_descriptor.0, security, from, to).map(HexBytes)
        };
        owned().unwrap_or_else(|| h.root_security_descriptor.clone())
    }

    /// The share persona of a tree's `share_index` (one past the list is the home share).
    pub(crate) fn share_at(&self, index: usize) -> Option<std::borrow::Cow<'_, SharePersona>> {
        if let Some(s) = self.persona.shares.get(index) {
            return Some(std::borrow::Cow::Borrowed(s));
        }
        if index != self.persona.shares.len() {
            return None;
        }
        let anyone = SessionPrincipal {
            kind: SessionKind::Guest,
            principal: None,
            username: None,
            domain: None,
        };
        self.home_share(&anyone).map(std::borrow::Cow::Owned)
    }

    fn alloc_tree_id(&mut self, sid: u64) -> u32 {
        let scheme = self.persona.tree.tree_id;
        for _ in 0..64 {
            let n = self.counters.tree;
            self.counters.tree = n.wrapping_add(1);
            let id = (scheme.nth(n, self.random_u64()) & 0xFFFF_FFFF) as u32;
            let taken = self
                .sessions
                .get(&sid)
                .is_some_and(|s| s.trees.contains_key(&id));
            if id != 0 && id != u32::MAX && !taken {
                return id;
            }
        }
        (self.random_u64() as u32) | 1
    }

    pub(crate) async fn tree_disconnect(&mut self, req: &Request<'_>) -> Reply {
        self.abandon_creates(
            |p| p.session_id == req.session_id && p.tree_id == req.tree_id,
            nt::CANCELLED,
        );
        let ids: Vec<u64> = self
            .opens
            .iter()
            .filter(|(_, o)| o.session_id == req.session_id && o.tree_id == req.tree_id)
            .map(|(k, _)| *k)
            .collect();
        for id in ids {
            self.close_open(id).await;
        }
        let share = self
            .sessions
            .get_mut(&req.session_id)
            .and_then(|s| s.trees.remove(&req.tree_id))
            .map(|t| t.share_name)
            .unwrap_or_default();
        self.emit(SmbEvent::TreeDisconnect {
            session_id: req.session_id,
            share,
        });
        Reply::ok(smb2::empty4_body())
    }
}

/// The session key an anonymous NTLM logon leaves the session with (MS-NLMP 3.2.5.1.2): the
/// `KeyExchangeKey` is all zero, so it is the `EncryptedRandomSessionKey` of the AUTHENTICATE
/// in `token` decrypted with zeros when key exchange was negotiated, and zero otherwise.
fn anonymous_session_key(token: &[u8]) -> [u8; 16] {
    const KEY_EXCHANGE: u32 = 0x4000_0000;
    let zero = [0; 16];
    let Some(message) = token
        .windows(12)
        .position(|w| w == b"NTLMSSP\0\x03\0\0\0")
        .and_then(|at| token.get(at..))
    else {
        return zero;
    };
    let le32 = |at: usize| {
        message
            .get(at..at + 4)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes)
    };
    // `EncryptedRandomSessionKeyFields` at 52, `NegotiateFlags` at 60.
    let (Some(flags), Some(lengths), Some(offset)) = (le32(60), le32(52), le32(56)) else {
        return zero;
    };
    if flags & KEY_EXCHANGE == 0 || lengths & 0xFFFF != 16 {
        return zero;
    }
    let sealed: Option<[u8; 16]> = usize::try_from(offset)
        .ok()
        .and_then(|o| message.get(o..o.checked_add(16)?))
        .and_then(|b| b.try_into().ok());
    sealed.map_or(zero, |s| crypto::rc4(&zero, s))
}

/// Whether a captured credential is an anonymous (null) logon.
fn is_anonymous(c: &CapturedCredential) -> bool {
    let no_user = c.username.as_deref().is_none_or(|u| u.trim().is_empty());
    let no_secret = match &c.secret {
        CapturedSecret::None => true,
        CapturedSecret::Plaintext { password } => password.is_empty(),
        CapturedSecret::PlaintextBytes { password } => password.is_empty(),
        CapturedSecret::ChallengeResponse { response, .. } => response.len() <= 1,
        _ => false,
    };
    no_user && no_secret
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anonymous_detection() {
        let mut c = CapturedCredential {
            mechanism: "ntlm".into(),
            username: Some(String::new()),
            domain: None,
            workstation: Some("WS1".into()),
            secret: CapturedSecret::None,
        };
        assert!(is_anonymous(&c));
        c.username = Some("bob".into());
        assert!(!is_anonymous(&c));
        c.username = None;
        c.secret = CapturedSecret::Plaintext {
            password: "x".into(),
        };
        assert!(!is_anonymous(&c));
    }

    #[test]
    fn u16_lists_are_bounded() {
        assert_eq!(u16_list(&[2, 0, 0, 0, 1, 0, 2, 0], 0, 4), vec![1, 2]);
        assert_eq!(u16_list(&[9, 0, 0, 0, 1, 0], 0, 4), vec![1]);
        assert!(u16_list(&[], 0, 4).is_empty());
    }
}
