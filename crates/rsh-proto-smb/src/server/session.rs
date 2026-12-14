//! `NEGOTIATE`, `SESSION_SETUP`, `LOGOFF`, `TREE_CONNECT` and `TREE_DISCONNECT`.

use std::collections::HashMap;
use std::net::IpAddr;

use rsh_base::{AuthDecision, CapturedCredential, CapturedSecret, Mechanism, TokenStep};

use super::{Conn, Negotiated, Reply, Request, Session, Tree, nt};
use crate::crypto;
use crate::events::{
    AnomalyKind, AuthOutcome, ClientContext, NegotiateInfo, SessionKind, SessionPrincipal,
    SessionSummary, SmbEvent,
};
use crate::persona::{
    ContextRule, DialectPersona, DialectSelection, NoCommon, ShareKind, StartTimeSource,
};
use crate::smb2::{self, msg};
use crate::wire::{Put, Reader, filetime_from_unix, from_utf16le};

/// A negotiate context: (type, data).
type NegContext = (u16, Vec<u8>);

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
    fn negotiate_contexts(
        &self,
        client: &[(u16, Vec<u8>)],
    ) -> Result<(Vec<NegContext>, Option<u16>), u32> {
        let mut out = Vec::new();
        let mut signing = None;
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
                        return Err(self.persona.status.invalid_parameter);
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
                        d.put_u32(*flags);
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
        Ok((out, signing))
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
            r.close = Some(crate::events::EndReason::ServerClosed {
                detail: "no common dialect".into(),
            });
            return r;
        };
        let dialect = entry.dialect;
        let (contexts, signing_algo) = if dialect == 0x0311 {
            match self.negotiate_contexts(&n.contexts) {
                Ok(c) => c,
                Err(status) => return Reply::err(status),
            }
        } else {
            (Vec::new(), None)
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
        if ss.flags & SESSION_SETUP_BINDING != 0 {
            self.anomaly(
                AnomalyKind::Other,
                Some(smb2::cmd::SESSION_SETUP),
                "session binding requested",
                &[],
            );
            return Reply::err(st.request_not_accepted);
        }
        let mut sid = req.hdr.session_id;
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
        session.legs = session.legs.saturating_add(1);
        if session.legs > max_legs {
            self.sessions.remove(&sid);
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
        match step {
            TokenStep::Continue(token) => {
                let mut r = Reply::with_status(
                    nt::MORE_PROCESSING_REQUIRED,
                    msg::session_setup_response(0, &token),
                );
                r.session_id = Some(sid);
                r.preauth_session = (neg.dialect == 0x0311).then_some(sid);
                r.no_sign = true;
                r
            }
            TokenStep::Failed { output: _, reason } => {
                self.sessions.remove(&sid);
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
                r.session_id = Some(sid);
                r.no_sign = true;
                r
            }
            TokenStep::Complete {
                output,
                credential,
                decision,
                session_key,
            } => self.complete_auth(
                sid,
                &neg,
                ss.security_mode,
                mechanism,
                output,
                credential,
                decision,
                session_key,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn complete_auth(
        &mut self,
        sid: u64,
        neg: &Negotiated,
        client_security_mode: u8,
        mechanism: &'static str,
        output: Option<Vec<u8>>,
        credential: CapturedCredential,
        decision: AuthDecision,
        session_key: Option<Vec<u8>>,
    ) -> Reply {
        let p = self.persona.clone();
        let st = p.status;
        let anonymous = is_anonymous(&credential);
        let outcome = match &decision {
            AuthDecision::Accept { .. } => AuthOutcome::Authenticated,
            AuthDecision::Reject if anonymous && p.session.allow_anonymous => {
                AuthOutcome::Anonymous
            }
            AuthDecision::Reject if !anonymous && p.session.guest_fallback => AuthOutcome::Guest,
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
                self.sessions.remove(&sid);
                let mut r = Reply::err(st.logon_failure);
                r.no_sign = true;
                r
            }
            AuthOutcome::Anonymous | AuthOutcome::Guest => {
                let (kind, flag) = if outcome == AuthOutcome::Anonymous {
                    (SessionKind::Anonymous, smb2::SESSION_FLAG_IS_NULL)
                } else {
                    (SessionKind::Guest, smb2::SESSION_FLAG_IS_GUEST)
                };
                if let Some(s) = self.sessions.get_mut(&sid) {
                    s.valid = true;
                    s.kind = kind;
                    s.exchange = None;
                    s.signing_key = None;
                    s.signing_required = false;
                    s.principal = SessionPrincipal {
                        kind,
                        principal: None,
                        username: credential.username.clone(),
                        domain: credential.domain.clone(),
                    };
                }
                let mut r = Reply::ok(msg::session_setup_response(flag, &p.session.accept_token.0));
                r.no_sign = true;
                r
            }
            AuthOutcome::Authenticated => {
                let key = session_key.as_deref().map(|k| {
                    let preauth = self.sessions.get(&sid).map(|s| s.preauth);
                    crypto::derive_signing_key(neg.dialect, k, preauth.as_ref(), neg.signing_algo)
                });
                if let Some(s) = self.sessions.get_mut(&sid) {
                    s.valid = true;
                    s.kind = SessionKind::Authenticated;
                    s.exchange = None;
                    s.signing_key = key.clone();
                    s.signing_required = signing_required && key.is_some();
                    s.principal = SessionPrincipal {
                        kind: SessionKind::Authenticated,
                        principal: principal.clone(),
                        username: credential.username.clone(),
                        domain: credential.domain.clone(),
                    };
                }
                let token = output.unwrap_or_default();
                let mut r = Reply::ok(msg::session_setup_response(0, &token));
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

    pub(crate) fn logoff(&mut self, req: &Request<'_>) -> Reply {
        let mut r = Reply::ok(smb2::empty4_body());
        r.sign = self.response_key(req.session_id, req.signed());
        if let Some(_s) = self.sessions.remove(&req.session_id) {
            let ids: Vec<u64> = self
                .opens
                .iter()
                .filter(|(_, o)| o.session_id == req.session_id)
                .map(|(k, _)| *k)
                .collect();
            for id in ids {
                self.drop_open(id);
            }
            self.notifies.retain(|n| n.session_id != req.session_id);
            self.emit(SmbEvent::Logoff {
                session_id: req.session_id,
            });
        }
        r
    }

    fn server_name_ok(&self, server: &str) -> bool {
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
        let parsed = path
            .strip_prefix("\\\\")
            .and_then(|rest| rest.split_once('\\'))
            .filter(|(server, share)| {
                !server.is_empty() && !share.is_empty() && !share.contains('\\')
            });
        let Some((server, share)) = parsed.map(|(a, b)| (a.to_owned(), b.to_owned())) else {
            self.emit(SmbEvent::TreeConnect {
                session_id: req.session_id,
                path,
                server: String::new(),
                share: String::new(),
                accepted: false,
                status: st.invalid_parameter,
            });
            return Reply::err(st.invalid_parameter);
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
        if !self.server_name_ok(server) {
            return Err(st.bad_network_name);
        }
        let Some((index, sp)) = p.share(share) else {
            return Err(st.bad_network_name);
        };
        let Some(session) = self.sessions.get(&req.session_id) else {
            return Err(st.user_session_deleted);
        };
        let access = match session.kind {
            SessionKind::Anonymous => sp.access.anonymous,
            SessionKind::Guest => sp.access.guest,
            SessionKind::Authenticated => sp.access.authenticated,
        };
        let Some(maximal_access) = access else {
            return Err(st.access_denied);
        };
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
            },
        );
        let mut r = Reply::ok(msg::tree_connect_response(
            sp.kind.wire(),
            sp.flags,
            sp.capabilities,
            maximal_access,
        ));
        r.tree_id = Some(tree_id);
        Ok(r)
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
