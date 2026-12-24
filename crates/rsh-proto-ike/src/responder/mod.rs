//! The sans-IO responder.
//!
//! The caller owns the sockets and the clock. It feeds every datagram to
//! [`Responder::handle_datagram`], calls [`Responder::poll_timeout`] when
//! [`Responder::next_timeout`] is reached, and carries out the returned [`Action`]s: sending
//! datagrams, and asking the farm's [`rsh_base::AuthPolicy`] for a verdict, which it hands back
//! through [`Responder::auth_decided`]. `now` is always [`rsh_base::Env::monotonic`] of the
//! environment given to [`Responder::new`].

mod build;
mod select;
mod table;
mod v1;
mod v2;
mod xauth;

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::hash::{Hash, Hasher};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{AuthDecision, AuthPolicy, CapturedCredential, ConnInfo, Env, Transport};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::codec::{self, Anomaly, Body, CodecLimits, IkeVersion, Message, Payload, Port4500};
use crate::crypto::HashAlg;
use crate::event::{
    AmplificationEvent, AnomalyDetail, AnomalyEvent, ClientOffer, CloseReason, Counters,
    CredentialEvent, DropReason, ExchangeEvent, HexBytes, IdentityEvent, IdentitySource, IkeEvent,
    IkeObserver, OfferedProposals, ProtocolAnomaly, RetransmissionEvent, SaClosedEvent,
    ScannerBehaviour, ScannerEvent, VendorIdSeen,
};
use crate::fingerprint::fingerprint;
use crate::persona::{IkePersona, PersonaError, PskConfig, Reaction, ResponseKind};
use crate::vendor::VendorIdTable;

pub use table::Rate;
use table::{Amp, InitKey, Sa, SaKey, SaTable, SourceTable, reported, versions};

/// Resource bounds. These protect the host and are not part of what an attacker should be
/// able to distinguish from the real product under normal load.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub codec: CodecLimits,
    /// Half-open exchanges, all sources together. A full table evicts the oldest.
    pub max_half_open: usize,
    /// Half-open exchanges per source address; beyond it new exchanges are refused.
    pub max_half_open_per_source: usize,
    /// Source records kept for budgets and scanner detection (least recently seen evicted).
    pub max_tracked_sources: usize,
    /// Datagrams accepted per source.
    pub source_rate: Rate,
    /// Diffie-Hellman computations and decryptions, all sources together.
    pub expensive_rate: Rate,
    /// Delayed datagrams waiting for their send time.
    pub max_pending_sends: usize,
    /// Plaintext bytes kept while reassembling one fragmented message.
    pub max_reassembly_bytes: usize,
    /// Distinct proposal sets or identities from one source that make it a scanner.
    pub enumeration_threshold: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            codec: CodecLimits::default(),
            max_half_open: 512,
            max_half_open_per_source: 16,
            max_tracked_sources: 4096,
            source_rate: Rate {
                burst: 40,
                per_second: 20,
            },
            expensive_rate: Rate {
                burst: 64,
                per_second: 32,
            },
            max_pending_sends: 2048,
            max_reassembly_bytes: 65_536,
            enumeration_threshold: 3,
        }
    }
}

/// Deployment settings of one responder.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponderConfig {
    /// Decoy identifier put in every [`ConnInfo`].
    pub decoy_id: String,
    /// Local ports that carry the non-ESP marker (normally 4500).
    pub nat_t_ports: Vec<u16>,
    pub limits: Limits,
    /// Labels for vendor identifiers in events (informational).
    pub vendor_ids: VendorIdTable,
}

/// A datagram to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Datagram {
    /// Source address: the decoy address and port the request arrived on.
    pub local: SocketAddr,
    pub peer: SocketAddr,
    pub bytes: Vec<u8>,
}

/// Correlates an authorization request with its answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AuthTicket(pub u64);

/// A credential the farm's policy must judge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthRequest {
    pub ticket: AuthTicket,
    pub conn: ConnInfo,
    pub credential: CapturedCredential,
}

/// Something the caller must do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Send(Datagram),
    /// Call `AuthPolicy::check(conn, "ike", credential)` and pass the verdict to
    /// [`Responder::auth_decided`].
    Authorize(Box<AuthRequest>),
}

/// Sizes of the bounded state, for monitoring and tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateSizes {
    pub half_open: usize,
    pub tracked_sources: usize,
    pub timers: usize,
    pub pending_sends: usize,
}

/// Service name passed to the auth policy.
pub const SERVICE: &str = "ike";

enum TimerKind {
    Send(Datagram),
    Retransmit(SaKey, u64),
    Expire(SaKey),
}

struct Timer {
    due: Duration,
    seq: u64,
    kind: TimerKind,
}

impl PartialEq for Timer {
    fn eq(&self, other: &Self) -> bool {
        (self.due, self.seq) == (other.due, other.seq)
    }
}
impl Eq for Timer {}
impl PartialOrd for Timer {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Timer {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.due, self.seq).cmp(&(other.due, other.seq))
    }
}

/// One received request, as handlers see it.
pub(crate) struct Req<'a> {
    pub now: Duration,
    pub peer: SocketAddr,
    pub local: SocketAddr,
    pub nat_t_port: bool,
    /// The datagram as received.
    pub wire: &'a [u8],
    /// The IKE message (after any non-ESP marker).
    pub ike: &'a [u8],
    pub msg: &'a Message,
}

/// Where a response goes.
pub(crate) struct Dest {
    pub now: Duration,
    pub peer: SocketAddr,
    pub local: SocketAddr,
    pub nat_t_port: bool,
    pub i_spi: [u8; 8],
}

impl Dest {
    pub(crate) fn from_req(req: &Req<'_>) -> Self {
        Self {
            now: req.now,
            peer: req.peer,
            local: req.local,
            nat_t_port: req.nat_t_port,
            i_spi: req.msg.header.initiator_spi,
        }
    }
}

/// What handling a request produced.
#[derive(Default)]
pub(crate) struct Out {
    pub actions: Vec<Action>,
    pub responses: Vec<Vec<u8>>,
    pub outcome: String,
}

/// Values a reaction may need.
#[derive(Default, Clone)]
pub(crate) struct ReactExtras {
    pub preferred_group: Option<u16>,
    pub offending_type: Option<u8>,
    pub cookie: Option<Vec<u8>>,
}

/// The IKE responder state machine.
pub struct Responder {
    pub(crate) persona: Arc<IkePersona>,
    pub(crate) config: ResponderConfig,
    pub(crate) env: Arc<dyn Env>,
    pub(crate) auth: Arc<dyn AuthPolicy>,
    pub(crate) observer: Arc<dyn IkeObserver>,
    pub(crate) sas: SaTable,
    sources: SourceTable,
    expensive: table::Bucket,
    timers: BinaryHeap<Reverse<Timer>>,
    pending_sends: usize,
    timer_seq: u64,
    pub(crate) counters: Counters,
    pub(crate) spi_secret: Zeroizing<[u8; 32]>,
    pub(crate) cookie_secret: Zeroizing<[u8; 32]>,
    pub(crate) cookie_prev: Option<Zeroizing<[u8; 32]>>,
    pub(crate) cookie_version: u32,
    cookie_rotated: Duration,
    next_ticket: u64,
}

impl std::fmt::Debug for Responder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Responder")
            .field("persona", &self.persona.name)
            .field("sizes", &self.state_sizes())
            .finish_non_exhaustive()
    }
}

impl Responder {
    /// Creates a responder after validating the persona.
    pub fn new(
        persona: Arc<IkePersona>,
        config: ResponderConfig,
        env: Arc<dyn Env>,
        auth: Arc<dyn AuthPolicy>,
        observer: Arc<dyn IkeObserver>,
    ) -> Result<Self, PersonaError> {
        persona.validate()?;
        let now = env.monotonic();
        let expensive = table::Bucket::full(config.limits.expensive_rate, now);
        let spi_secret = Zeroizing::new(rsh_base::random_array::<32>(env.as_ref()));
        let cookie_secret = Zeroizing::new(rsh_base::random_array::<32>(env.as_ref()));
        Ok(Self {
            persona,
            config,
            env,
            auth,
            observer,
            sas: SaTable::default(),
            sources: SourceTable::default(),
            expensive,
            timers: BinaryHeap::new(),
            pending_sends: 0,
            timer_seq: 0,
            counters: Counters::default(),
            spi_secret,
            cookie_secret,
            cookie_prev: None,
            cookie_version: 0,
            cookie_rotated: now,
            next_ticket: 1,
        })
    }

    /// The persona in use.
    pub fn persona(&self) -> &IkePersona {
        &self.persona
    }

    /// Counters for everything received, sent and dropped.
    pub fn counters(&self) -> &Counters {
        &self.counters
    }

    /// Sizes of the bounded state.
    pub fn state_sizes(&self) -> StateSizes {
        StateSizes {
            half_open: self.sas.len(),
            tracked_sources: self.sources.len(),
            timers: self.timers.len(),
            pending_sends: self.pending_sends,
        }
    }

    /// When [`Responder::poll_timeout`] should next be called.
    pub fn next_timeout(&self) -> Option<Duration> {
        self.timers.peek().map(|Reverse(t)| t.due)
    }

    /// Handles one datagram received from `peer` on the decoy address `local`.
    pub fn handle_datagram(
        &mut self,
        now: Duration,
        peer: SocketAddr,
        local: SocketAddr,
        bytes: &[u8],
    ) -> Vec<Action> {
        self.rotate_cookie_secret(now);
        self.counters.datagrams = self.counters.datagrams.saturating_add(1);
        let nat_t_port = self.config.nat_t_ports.contains(&local.port());
        let ike = if nat_t_port {
            match codec::classify_port4500(bytes) {
                Port4500::Ike(rest) => rest,
                Port4500::Keepalive => {
                    self.counters.keepalives = self.counters.keepalives.saturating_add(1);
                    return Vec::new();
                }
                Port4500::Esp => {
                    self.counters.drop(DropReason::Esp);
                    return Vec::new();
                }
                Port4500::Malformed => {
                    self.counters.drop(DropReason::NatTPortMalformed);
                    self.anomaly(
                        &self.conn(peer, local, &[0; 8]),
                        None,
                        AnomalyDetail::Protocol {
                            anomaly: ProtocolAnomaly::NotIkeOnNatTPort,
                        },
                    );
                    return Vec::new();
                }
            }
        } else {
            bytes
        };
        let limits = &self.config.limits;
        let (rate, cap) = (limits.source_rate, limits.max_tracked_sources);
        let src = self.sources.touch(peer.ip(), now, rate, cap);
        if !src.bucket.take(rate, now) {
            self.counters.drop(DropReason::SourceRate);
            return Vec::new();
        }
        src.requests = src.requests.saturating_add(1);
        if self
            .persona
            .max_message_bytes
            .is_some_and(|m| ike.len() > m)
        {
            self.counters.drop(DropReason::TooLong);
            let conn = self.conn(peer, local, &[0; 8]);
            self.exchange_event(
                &conn,
                None,
                bytes,
                nat_t_port,
                &Out {
                    outcome: "dropped:longer_than_receive_buffer".into(),
                    ..Out::default()
                },
            );
            return Vec::new();
        }
        // Only a first message (no responder SPI yet) may have its length field overlooked.
        let relaxed = (self.persona.ignore_header_length && ike.get(8..16) == Some(&[0u8; 8]))
            .then(|| with_true_length(ike))
            .flatten();
        let parsed =
            match codec::parse(relaxed.as_deref().unwrap_or(ike), &self.config.limits.codec) {
                Ok(p) => p,
                Err(a) => {
                    let reason = match a.kind {
                        codec::AnomalyKind::TooLong { .. } => DropReason::TooLong,
                        _ => DropReason::TooShort,
                    };
                    self.counters.drop(reason);
                    let conn = self.conn(peer, local, &[0; 8]);
                    self.anomaly(&conn, None, AnomalyDetail::Codec(a));
                    self.exchange_event(
                        &conn,
                        None,
                        bytes,
                        nat_t_port,
                        &Out {
                            outcome: "dropped:unparsable".into(),
                            ..Out::default()
                        },
                    );
                    return Vec::new();
                }
            };
        let msg = parsed.message;
        let version = msg.header.ike_version();
        let conn = self.conn(peer, local, &msg.header.initiator_spi);
        for a in &parsed.anomalies {
            self.anomaly(&conn, version, AnomalyDetail::Codec(a.clone()));
        }
        let req = Req {
            now,
            peer,
            local,
            nat_t_port,
            wire: bytes,
            ike,
            msg: &msg,
        };
        let mut out = Out::default();
        let persona = Arc::clone(&self.persona);
        match version {
            None => {
                self.note_version(&req, versions::OTHER);
                let answered = persona
                    .version_reply_exchanges
                    .as_ref()
                    .is_none_or(|l| l.contains(&msg.header.exchange_type));
                if !answered {
                    out.outcome = "dropped:unknown_version".into();
                } else {
                    self.react(
                        &req,
                        &mut out,
                        &persona.reactions.unknown_major_version,
                        "unknown_major_version",
                        ReactExtras::default(),
                    );
                }
            }
            Some(IkeVersion::V1) => {
                self.note_version(&req, versions::V1);
                if persona.ikev1.is_some() {
                    self.v1_handle(&req, &mut out, &parsed.anomalies);
                } else {
                    self.react(
                        &req,
                        &mut out,
                        &persona.reactions.v1_not_supported,
                        "v1_not_supported",
                        ReactExtras::default(),
                    );
                }
            }
            Some(IkeVersion::V2) => {
                self.note_version(&req, versions::V2);
                if persona.ikev2.is_some() {
                    self.v2_handle(&req, &mut out, &parsed.anomalies);
                } else {
                    self.react(
                        &req,
                        &mut out,
                        &persona.reactions.v2_not_supported,
                        "v2_not_supported",
                        ReactExtras::default(),
                    );
                }
            }
        }
        self.exchange_event(&conn, Some(&msg), bytes, nat_t_port, &out);
        self.compact_timers();
        out.actions
    }

    /// Hands back the farm's verdict on an [`AuthRequest`]. Sends the persona's refusal and
    /// discards the exchange.
    pub fn auth_decided(
        &mut self,
        now: Duration,
        ticket: AuthTicket,
        decision: &AuthDecision,
    ) -> Vec<Action> {
        let Some(key) = self.sas.by_ticket(ticket.0) else {
            self.counters.drop(DropReason::StaleAuthorization);
            return Vec::new();
        };
        let Some(mut sa) = self.sas.take(&key) else {
            self.counters.drop(DropReason::StaleAuthorization);
            return Vec::new();
        };
        self.sas.clear_ticket(ticket.0);
        sa.ticket = None;
        let accepted = matches!(decision, AuthDecision::Accept { .. });
        let mut out = Out::default();
        let keep = match key.version {
            IkeVersion::V1 => self.v1_finish(now, &mut sa, accepted, &mut out),
            IkeVersion::V2 => self.v2_finish(now, &mut sa, accepted, &mut out),
        };
        let conn = self.sa_conn(&sa);
        self.emit(IkeEvent::Exchange(ExchangeEvent {
            conn: conn.clone(),
            version: Some(key.version),
            exchange_type: Some(sa.exchange_type),
            message_id: None,
            nat_t_port: sa.nat_t_port,
            request: Vec::new(),
            responses: out.responses.iter().cloned().map(HexBytes).collect(),
            outcome: out.outcome.clone(),
        }));
        if keep {
            self.restore_sa(sa);
        } else {
            let requests = sa.requests;
            self.discard_sa(sa);
            self.emit(IkeEvent::SaClosed(SaClosedEvent {
                conn,
                reason: CloseReason::Finished,
                requests,
            }));
        }
        out.actions
    }

    /// Fires due timers: delayed sends, retransmissions and expiries.
    pub fn poll_timeout(&mut self, now: Duration) -> Vec<Action> {
        let mut actions = Vec::new();
        while let Some(Reverse(top)) = self.timers.peek() {
            if top.due > now {
                break;
            }
            let Some(Reverse(timer)) = self.timers.pop() else {
                break;
            };
            match timer.kind {
                TimerKind::Send(d) => {
                    self.pending_sends = self.pending_sends.saturating_sub(1);
                    self.count_sent(d.bytes.len());
                    actions.push(Action::Send(d));
                }
                TimerKind::Retransmit(key, generation) => {
                    self.retransmit(now, timer.due, key, generation, &mut actions);
                }
                TimerKind::Expire(key) => self.expire(now, key),
            }
        }
        self.compact_timers();
        actions
    }

    // -----------------------------------------------------------------------------------------
    // Plumbing shared by both versions
    // -----------------------------------------------------------------------------------------

    pub(crate) fn conn(&self, peer: SocketAddr, local: SocketAddr, i_spi: &[u8; 8]) -> ConnInfo {
        ConnInfo {
            peer,
            local,
            transport: Transport::Udp,
            decoy_id: self.config.decoy_id.clone(),
            session_id: format!("ike-{}", hex::encode(i_spi)),
            tls: None,
        }
    }

    pub(crate) fn sa_conn(&self, sa: &Sa) -> ConnInfo {
        self.conn(sa.peer, sa.local, &sa.key.i_spi)
    }

    pub(crate) fn emit(&self, e: IkeEvent) {
        self.observer.on_event(&e);
    }

    pub(crate) fn anomaly(
        &self,
        conn: &ConnInfo,
        version: Option<IkeVersion>,
        detail: AnomalyDetail,
    ) {
        self.emit(IkeEvent::Anomaly(AnomalyEvent {
            conn: conn.clone(),
            version,
            detail,
        }));
    }

    pub(crate) fn protocol_anomaly(&self, req: &Req<'_>, version: IkeVersion, a: ProtocolAnomaly) {
        let conn = self.conn(req.peer, req.local, &req.msg.header.initiator_spi);
        self.anomaly(&conn, Some(version), AnomalyDetail::Protocol { anomaly: a });
    }

    fn exchange_event(
        &self,
        conn: &ConnInfo,
        msg: Option<&Message>,
        request: &[u8],
        nat_t_port: bool,
        out: &Out,
    ) {
        self.emit(IkeEvent::Exchange(ExchangeEvent {
            conn: conn.clone(),
            version: msg.and_then(|m| m.header.ike_version()),
            exchange_type: msg.map(|m| m.header.exchange_type),
            message_id: msg.map(|m| m.header.message_id),
            nat_t_port,
            request: request.to_vec(),
            responses: out.responses.iter().cloned().map(HexBytes).collect(),
            outcome: out.outcome.clone(),
        }));
    }

    pub(crate) fn emit_credential(
        &self,
        conn: &ConnInfo,
        credential: &CapturedCredential,
        matches_persona_key: Option<bool>,
        certificates: Vec<Vec<u8>>,
    ) {
        self.emit_credential_checked(conn, credential, matches_persona_key, certificates, None);
    }

    /// [`Self::emit_credential`] with the verification of a signature attempt.
    pub(crate) fn emit_credential_checked(
        &self,
        conn: &ConnInfo,
        credential: &CapturedCredential,
        matches_persona_key: Option<bool>,
        certificates: Vec<Vec<u8>>,
        signature: Option<crate::event::SignatureCheck>,
    ) {
        self.emit(IkeEvent::Credential(CredentialEvent {
            conn: conn.clone(),
            credential: credential.clone(),
            matches_persona_key,
            certificates: certificates.into_iter().map(HexBytes).collect(),
            signature,
        }));
    }

    pub(crate) fn emit_identity(
        &self,
        conn: &ConnInfo,
        source: IdentitySource,
        id_type: u8,
        raw: &[u8],
    ) -> String {
        let value = id_text(id_type, raw);
        self.emit(IkeEvent::Identity(IdentityEvent {
            conn: conn.clone(),
            source,
            id_type,
            value: value.clone(),
            raw: raw.to_vec(),
        }));
        value
    }

    /// Emits the client-offer event and notes the proposal set for enumeration detection.
    pub(crate) fn offer(&mut self, req: &Req<'_>, version: IkeVersion) {
        let msg = req.msg;
        let proposals = match version {
            IkeVersion::V1 => OfferedProposals::V1(
                msg.payloads
                    .iter()
                    .filter_map(|p| match &p.body {
                        Body::SaV1(sa) => Some(sa.proposals.clone()),
                        _ => None,
                    })
                    .flatten()
                    .collect(),
            ),
            IkeVersion::V2 => OfferedProposals::V2(
                msg.payloads
                    .iter()
                    .filter_map(|p| match &p.body {
                        Body::SaV2(sa) => Some(sa.proposals.clone()),
                        _ => None,
                    })
                    .flatten()
                    .collect(),
            ),
        };
        let vendor_ids = client_vids(msg)
            .into_iter()
            .map(|data| VendorIdSeen {
                label: self.config.vendor_ids.label(&data).map(str::to_owned),
                data,
            })
            .collect();
        let mut ke_group = None;
        let mut ke_len = None;
        let mut nonce_len = None;
        for p in &msg.payloads {
            match &p.body {
                Body::KeV1 { data } => ke_len = Some(data.len()),
                Body::KeV2(k) => {
                    ke_group = Some(k.group);
                    ke_len = Some(k.data.len());
                }
                Body::Nonce { data } => nonce_len = Some(data.len()),
                _ => {}
            }
        }
        let fp = fingerprint(msg);
        let proposal_hash = {
            let mut h = std::hash::DefaultHasher::new();
            serde_json_like(&proposals).hash(&mut h);
            h.finish()
        };
        let conn = self.conn(req.peer, req.local, &msg.header.initiator_spi);
        self.emit(IkeEvent::ClientOffer(ClientOffer {
            conn: conn.clone(),
            version,
            exchange_type: msg.header.exchange_type,
            payload_order: msg.payloads.iter().map(|p| p.payload_type).collect(),
            proposals,
            vendor_ids,
            notify_types: client_notifies(msg),
            ke_group,
            ke_len,
            nonce_len,
            fingerprint: fp,
        }));
        let threshold = self.config.limits.enumeration_threshold;
        if let Some(src) = self.sources.get_mut(&req.peer.ip()) {
            let n = src.proposal_sets.add(proposal_hash);
            if n >= threshold && src.reported & reported::TRANSFORMS == 0 {
                src.reported |= reported::TRANSFORMS;
                self.emit(IkeEvent::Scanner(ScannerEvent {
                    conn,
                    behaviour: ScannerBehaviour::TransformEnumeration,
                    count: n,
                }));
            }
        }
    }

    /// Notes an aggressive-mode identity for enumeration detection.
    pub(crate) fn note_identity(&mut self, req: &Req<'_>, identity: &[u8]) {
        let mut h = std::hash::DefaultHasher::new();
        identity.hash(&mut h);
        let threshold = self.config.limits.enumeration_threshold;
        let conn = self.conn(req.peer, req.local, &req.msg.header.initiator_spi);
        if let Some(src) = self.sources.get_mut(&req.peer.ip()) {
            let n = src.identities.add(h.finish());
            if n >= threshold && src.reported & reported::IDENTITIES == 0 {
                src.reported |= reported::IDENTITIES;
                self.emit(IkeEvent::Scanner(ScannerEvent {
                    conn,
                    behaviour: ScannerBehaviour::IdentityEnumeration,
                    count: n,
                }));
            }
        }
    }

    fn note_version(&mut self, req: &Req<'_>, bit: u8) {
        let conn = self.conn(req.peer, req.local, &req.msg.header.initiator_spi);
        if let Some(src) = self.sources.get_mut(&req.peer.ip()) {
            src.versions |= bit;
            let probing = src.versions & versions::OTHER != 0
                || src.versions & (versions::V1 | versions::V2) == (versions::V1 | versions::V2);
            if probing && src.reported & reported::VERSIONS == 0 {
                src.reported |= reported::VERSIONS;
                let count = src.versions.count_ones();
                self.emit(IkeEvent::Scanner(ScannerEvent {
                    conn,
                    behaviour: ScannerBehaviour::VersionProbing,
                    count,
                }));
            }
        }
    }

    /// Takes one unit of the expensive-work budget.
    pub(crate) fn expensive_ok(&mut self, now: Duration) -> bool {
        let rate = self.config.limits.expensive_rate;
        if self.expensive.take(rate, now) {
            self.counters.expensive_operations =
                self.counters.expensive_operations.saturating_add(1);
            true
        } else {
            self.counters.drop(DropReason::ExpensiveBudget);
            false
        }
    }

    /// A fresh responder SPI per the persona rule.
    pub(crate) fn gen_spi(&self, peer: SocketAddr, local: SocketAddr, i_spi: &[u8; 8]) -> [u8; 8] {
        build::responder_spi(
            &self.persona.responder_spi,
            self.spi_secret.as_slice(),
            self.env.as_ref(),
            peer,
            local,
            i_spi,
        )
    }

    /// A responder SPI for a new exchange: the persona's rule, unless that gives one an
    /// exchange already holds (a rule over the peer and its SPI alone gives two first
    /// messages the same one), then random bytes after the fixed prefix. `None`: none is
    /// free.
    pub(crate) fn fresh_spi(&self, req: &Req<'_>, version: IkeVersion) -> Option<[u8; 8]> {
        let i_spi = req.msg.header.initiator_spi;
        let mut r_spi = self.gen_spi(req.peer, req.local, &i_spi);
        for _ in 0..16 {
            let key = SaKey {
                version,
                i_spi,
                r_spi,
            };
            if self.sas.get(&key).is_none() {
                return Some(r_spi);
            }
            self.env.fill_random(&mut r_spi);
            let prefix = &self.persona.responder_spi.fixed_prefix;
            for (dst, src) in r_spi.iter_mut().zip(prefix.iter()) {
                *dst = *src;
            }
            if r_spi == [0u8; 8] {
                r_spi[7] = 1;
            }
        }
        None
    }

    pub(crate) fn random(&self, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        self.env.fill_random(&mut v);
        v
    }

    /// [`Responder::lookup_psk`] for an identity of a known type: entries that name another
    /// type do not match. `identity` is its text, `raw` its bytes; entries are compared with
    /// the bytes, except for addresses and distinguished names, which have a text form.
    pub(crate) fn lookup_psk_typed(
        &self,
        cfg: &PskConfig,
        identity: &str,
        raw: &[u8],
        id_type: u8,
    ) -> Option<Zeroizing<Vec<u8>>> {
        if let Some(p) = self.auth.known_password(SERVICE, identity, None) {
            return Some(Zeroizing::new(p.into_bytes()));
        }
        let name = if matches!(id_type, 1 | 5 | 9) {
            identity.as_bytes()
        } else {
            raw
        };
        cfg.per_identity
            .iter()
            .find(|e| e.covers(name, Some(id_type)))
            .map(|e| Zeroizing::new(e.psk.bytes()))
            .or_else(|| cfg.default.as_ref().map(|d| Zeroizing::new(d.bytes())))
    }

    /// Pre-shared key for `identity`: the farm's honey account first, then the persona.
    pub(crate) fn lookup_psk(&self, cfg: &PskConfig, identity: &str) -> Option<Zeroizing<Vec<u8>>> {
        if let Some(p) = self.auth.known_password(SERVICE, identity, None) {
            return Some(Zeroizing::new(p.into_bytes()));
        }
        cfg.per_identity
            .iter()
            .find(|e| e.covers(identity.as_bytes(), None))
            .map(|e| Zeroizing::new(e.psk.bytes()))
            .or_else(|| cfg.default.as_ref().map(|d| Zeroizing::new(d.bytes())))
    }

    pub(crate) fn new_ticket(&mut self) -> u64 {
        let t = self.next_ticket;
        self.next_ticket = self.next_ticket.wrapping_add(1).max(1);
        t
    }

    fn delay(&self, kind: ResponseKind) -> Duration {
        let r = self.persona.delays.range(kind);
        let span = r.max_ms.saturating_sub(r.min_ms);
        let extra = if span == 0 {
            0
        } else {
            let v = u64::from_le_bytes(rsh_base::random_array::<8>(self.env.as_ref()));
            v % span.saturating_add(1)
        };
        Duration::from_millis(r.min_ms.saturating_add(extra))
    }

    fn count_sent(&mut self, len: usize) {
        self.counters.responses = self.counters.responses.saturating_add(1);
        self.counters.response_bytes = self
            .counters
            .response_bytes
            .saturating_add(u64::try_from(len).unwrap_or(u64::MAX));
    }

    fn amp_limit(&self, request_len: usize) -> usize {
        let l = (request_len as f64) * self.persona.max_amplification;
        if l.is_finite() && l > 0.0 {
            l as usize
        } else {
            0
        }
    }

    /// Sends (or schedules) a response to `req`, within the amplification budget `amp`.
    /// Returns the wire bytes and the delay applied, or `None` when withheld.
    pub(crate) fn send(
        &mut self,
        req: &Req<'_>,
        out: &mut Out,
        amp: &mut Amp,
        ike_bytes: Vec<u8>,
        kind: ResponseKind,
    ) -> Option<(Vec<u8>, Duration)> {
        self.send_to(&Dest::from_req(req), out, amp, ike_bytes, kind)
    }

    /// [`Responder::send`] to an explicit destination.
    pub(crate) fn send_to(
        &mut self,
        req: &Dest,
        out: &mut Out,
        amp: &mut Amp,
        ike_bytes: Vec<u8>,
        kind: ResponseKind,
    ) -> Option<(Vec<u8>, Duration)> {
        let wire = if req.nat_t_port {
            let mut v = codec::NON_ESP_MARKER.to_vec();
            v.extend_from_slice(&ike_bytes);
            v
        } else {
            ike_bytes
        };
        let limit = self.amp_limit(amp.request_len);
        if amp.sent.saturating_add(wire.len()) > limit {
            self.counters.drop(DropReason::Amplification);
            self.emit(IkeEvent::Amplification(AmplificationEvent {
                conn: self.conn(req.peer, req.local, &req.i_spi),
                request_len: amp.request_len,
                already_sent: amp.sent,
                withheld: wire.len(),
                limit,
            }));
            return None;
        }
        amp.sent = amp.sent.saturating_add(wire.len());
        let delay = self.delay(kind);
        out.responses.push(wire.clone());
        let d = Datagram {
            local: req.local,
            peer: req.peer,
            bytes: wire.clone(),
        };
        if delay.is_zero() {
            self.count_sent(wire.len());
            out.actions.push(Action::Send(d));
        } else if self.pending_sends >= self.config.limits.max_pending_sends {
            self.counters.drop(DropReason::PendingSendsFull);
            return None;
        } else {
            self.pending_sends = self.pending_sends.saturating_add(1);
            self.push_timer(req.now.saturating_add(delay), TimerKind::Send(d));
        }
        Some((wire, delay))
    }

    /// Sends several IKE messages as one response (fragments, or messages that go together):
    /// one delay for all, sent in order, each within the amplification budget `amp`. Returns
    /// the wire bytes sent and the delay, or `None` when nothing could be sent (a message
    /// withheld stops the ones after it).
    pub(crate) fn send_all_to(
        &mut self,
        req: &Dest,
        out: &mut Out,
        amp: &mut Amp,
        messages: Vec<Vec<u8>>,
        kind: ResponseKind,
    ) -> Option<(Vec<Vec<u8>>, Duration)> {
        let delay = self.delay(kind);
        let limit = self.amp_limit(amp.request_len);
        let mut sent = Vec::with_capacity(messages.len());
        for ike_bytes in messages {
            let wire = if req.nat_t_port {
                let mut v = codec::NON_ESP_MARKER.to_vec();
                v.extend_from_slice(&ike_bytes);
                v
            } else {
                ike_bytes
            };
            if amp.sent.saturating_add(wire.len()) > limit {
                self.counters.drop(DropReason::Amplification);
                self.emit(IkeEvent::Amplification(AmplificationEvent {
                    conn: self.conn(req.peer, req.local, &req.i_spi),
                    request_len: amp.request_len,
                    already_sent: amp.sent,
                    withheld: wire.len(),
                    limit,
                }));
                break;
            }
            let d = Datagram {
                local: req.local,
                peer: req.peer,
                bytes: wire.clone(),
            };
            if delay.is_zero() {
                self.count_sent(wire.len());
                out.actions.push(Action::Send(d));
            } else if self.pending_sends >= self.config.limits.max_pending_sends {
                self.counters.drop(DropReason::PendingSendsFull);
                break;
            } else {
                self.pending_sends = self.pending_sends.saturating_add(1);
                self.push_timer(req.now.saturating_add(delay), TimerKind::Send(d));
            }
            amp.sent = amp.sent.saturating_add(wire.len());
            out.responses.push(wire.clone());
            sent.push(wire);
        }
        if sent.is_empty() {
            None
        } else {
            Some((sent, delay))
        }
    }

    /// Sends a stateless reaction.
    pub(crate) fn react(
        &mut self,
        req: &Req<'_>,
        out: &mut Out,
        reaction: &Reaction,
        label: &str,
        extras: ReactExtras,
    ) {
        let h = &req.msg.header;
        let ctx = build::ElemCtx {
            peer: Some(req.peer),
            local: Some(req.local),
            i_spi: h.initiator_spi,
            r_spi: h.responder_spi,
            preferred_group: extras.preferred_group,
            offending_type: extras.offending_type,
            cookie: extras.cookie.as_deref(),
            ..build::ElemCtx::default()
        };
        let bytes = match reaction {
            Reaction::Silence => None,
            Reaction::NotifyV1(spec) => {
                let generated = self.gen_spi(req.peer, req.local, &h.initiator_spi);
                build::v1_notify(spec, h, generated, &ctx, self.env.as_ref())
            }
            Reaction::NotifyV2(spec) => {
                let generated = self.gen_spi(req.peer, req.local, &h.initiator_spi);
                let ctx = build::ElemCtx {
                    r_spi: match spec.responder_spi {
                        crate::persona::SpiChoice::Generated => generated,
                        crate::persona::SpiChoice::Zero => [0; 8],
                        crate::persona::SpiChoice::Echo => h.responder_spi,
                        crate::persona::SpiChoice::EchoOrGenerated => {
                            if h.responder_spi == [0; 8] {
                                generated
                            } else {
                                h.responder_spi
                            }
                        }
                    },
                    ..ctx
                };
                build::v2_notify_parts(spec, h, generated, &ctx, self.env.as_ref())
                    .and_then(|(hdr, p)| build::plain(hdr, vec![p]))
            }
            // Needs the phase-1 keys of an exchange: nothing to send without one.
            Reaction::DeleteV1(_) => None,
        };
        match bytes {
            None => out.outcome = format!("reaction:{label}:silence"),
            Some(b) => {
                let mut amp = Amp {
                    request_len: req.wire.len(),
                    sent: 0,
                };
                let sent = self.send(req, out, &mut amp, b, ResponseKind::Reaction);
                out.outcome = if sent.is_some() {
                    format!("reaction:{label}")
                } else {
                    format!("reaction:{label}:withheld")
                };
            }
        }
    }

    fn push_timer(&mut self, due: Duration, kind: TimerKind) {
        self.timer_seq = self.timer_seq.wrapping_add(1);
        self.timers.push(Reverse(Timer {
            due,
            seq: self.timer_seq,
            kind,
        }));
    }

    /// Makes room for a new exchange and inserts it, with its expiry timer.
    pub(crate) fn insert_sa(&mut self, sa: Sa) {
        if let Some(old) = self.sas.remove(&sa.key) {
            // The same exchange opened again (its first message came from another port).
            self.close(&old, CloseReason::Evicted);
        }
        if let Some(victim) = self
            .sas
            .oldest_if_full(self.config.limits.max_half_open.max(1))
            && let Some(old) = self.sas.remove(&victim)
        {
            self.counters.exchanges_evicted = self.counters.exchanges_evicted.saturating_add(1);
            self.emit(IkeEvent::SaClosed(SaClosedEvent {
                conn: self.sa_conn(&old),
                reason: CloseReason::Evicted,
                requests: old.requests,
            }));
        }
        self.counters.exchanges_created = self.counters.exchanges_created.saturating_add(1);
        let key = sa.key;
        let expires = sa.expires;
        self.sas.insert(sa);
        self.push_timer(expires, TimerKind::Expire(key));
    }

    /// Whether `peer` is below the persona's per-source block limit.
    pub(crate) fn source_not_blocked(&mut self, peer: SocketAddr) -> bool {
        let blocked = self
            .persona
            .block_half_open_per_source
            .is_some_and(|n| self.sas.source_count(peer.ip()) >= n);
        if blocked {
            self.counters.drop(DropReason::SourceHalfOpenCap);
        }
        !blocked
    }

    /// Whether `peer` may open another exchange.
    pub(crate) fn source_may_open(&mut self, peer: SocketAddr) -> bool {
        if self.sas.source_count(peer.ip()) >= self.config.limits.max_half_open_per_source {
            self.counters.drop(DropReason::SourceHalfOpenCap);
            false
        } else {
            true
        }
    }

    pub(crate) fn lifetime(&self) -> Duration {
        Duration::from_millis(self.persona.half_open_lifetime_ms)
    }

    /// Starts the retransmission schedule of `sa`'s last response, sent at `sent_at`.
    pub(crate) fn arm_retransmit(&mut self, sa: &mut Sa, sent_at: Duration, kind: ResponseKind) {
        sa.generation = sa.generation.wrapping_add(1);
        sa.retransmits_sent = 0;
        sa.retransmit_due = None;
        if sa.key.version == IkeVersion::V1
            && self
                .persona
                .retransmission
                .v1_kinds
                .as_ref()
                .is_some_and(|k| !k.contains(&kind))
        {
            return;
        }
        let schedule = match sa.key.version {
            IkeVersion::V1 => &self.persona.retransmission.v1,
            IkeVersion::V2 => &self.persona.retransmission.v2,
        };
        if let Some(iv) = schedule.interval(0) {
            let jitter = self.jitter(schedule.jitter_ms());
            let due = sent_at.saturating_add(Duration::from_millis(iv.saturating_add(jitter)));
            sa.retransmit_due = Some(due);
            let (key, generation) = (sa.key, sa.generation);
            self.push_timer(due, TimerKind::Retransmit(key, generation));
        }
    }

    /// Stops retransmissions of `sa`.
    pub(crate) fn disarm_retransmit(&self, sa: &mut Sa) {
        sa.generation = sa.generation.wrapping_add(1);
        sa.retransmit_due = None;
    }

    fn jitter(&self, max: u64) -> u64 {
        if max == 0 {
            return 0;
        }
        let v = u64::from_le_bytes(rsh_base::random_array::<8>(self.env.as_ref()));
        v % max.saturating_add(1)
    }

    /// Fires the retransmission scheduled at `scheduled` (polled at `now`). The next one is
    /// scheduled from `scheduled`, so that late polling does not stretch the schedule, and
    /// nothing is sent once the exchange's lifetime is over.
    fn retransmit(
        &mut self,
        now: Duration,
        scheduled: Duration,
        key: SaKey,
        generation: u64,
        actions: &mut Vec<Action>,
    ) {
        let limit_of = |s: &Self, len| s.amp_limit(len);
        let Some(sa) = self.sas.get(&key) else { return };
        // The due time tells an exchange that replaced one with the same key from it.
        let current = sa.generation == generation && sa.retransmit_due == Some(scheduled);
        if !current || sa.expires <= now {
            return;
        }
        let mut all = sa.last_responses();
        if key.version == IkeVersion::V1 && self.persona.retransmission.v1_last_datagram_only {
            all = all.split_off(all.len().saturating_sub(1));
        }
        if all.is_empty() {
            return;
        }
        let total: usize = all.iter().map(Vec::len).fold(0, usize::saturating_add);
        let limit = limit_of(self, sa.amp.request_len);
        let conn = self.sa_conn(sa);
        let (already, request_len, number) = (
            sa.amp.sent,
            sa.amp.request_len,
            sa.retransmits_sent.saturating_add(1),
        );
        if already.saturating_add(total) > limit {
            self.counters.drop(DropReason::Amplification);
            self.emit(IkeEvent::Amplification(AmplificationEvent {
                conn,
                request_len,
                already_sent: already,
                withheld: total,
                limit,
            }));
            if let Some(sa) = self.sas.get_mut(&key) {
                sa.retransmit_due = None;
            }
            return;
        }
        let schedule = match key.version {
            IkeVersion::V1 => self.persona.retransmission.v1.clone(),
            IkeVersion::V2 => self.persona.retransmission.v2.clone(),
        };
        let next = schedule.interval(number);
        let jitter = self.jitter(schedule.jitter_ms());
        let Some(sa) = self.sas.get_mut(&key) else {
            return;
        };
        sa.amp.sent = sa.amp.sent.saturating_add(total);
        sa.retransmits_sent = number;
        let (local, peer) = (sa.local, sa.peer);
        sa.retransmit_due = next.map(|iv| {
            scheduled
                .max(now.saturating_sub(Duration::from_millis(iv)))
                .saturating_add(Duration::from_millis(iv.saturating_add(jitter)))
        });
        let due = sa.retransmit_due;
        self.counters.retransmissions = self.counters.retransmissions.saturating_add(1);
        for bytes in all {
            self.count_sent(bytes.len());
            actions.push(Action::Send(Datagram { local, peer, bytes }));
        }
        self.emit(IkeEvent::Retransmission(RetransmissionEvent {
            conn,
            number,
            len: total,
        }));
        if let Some(due) = due {
            self.push_timer(due, TimerKind::Retransmit(key, generation));
        }
    }

    fn expire(&mut self, now: Duration, key: SaKey) {
        let Some(sa) = self.sas.get(&key) else { return };
        if sa.expires > now {
            let due = sa.expires;
            self.push_timer(due, TimerKind::Expire(key));
            return;
        }
        let Some(sa) = self.sas.remove(&key) else {
            return;
        };
        self.counters.exchanges_expired = self.counters.exchanges_expired.saturating_add(1);
        let conn = self.sa_conn(&sa);
        let single = sa.requests <= 1
            && self
                .sources
                .get(&sa.peer.ip())
                .is_some_and(|s| s.requests <= 1);
        if single {
            self.emit(IkeEvent::Scanner(ScannerEvent {
                conn: conn.clone(),
                behaviour: ScannerBehaviour::SingleProbe,
                count: 1,
            }));
        }
        self.emit(IkeEvent::SaClosed(SaClosedEvent {
            conn,
            reason: CloseReason::Expired,
            requests: sa.requests,
        }));
    }

    /// Closes an exchange on the client's request or after the final answer.
    pub(crate) fn close(&mut self, sa: &Sa, reason: CloseReason) {
        self.emit(IkeEvent::SaClosed(SaClosedEvent {
            conn: self.sa_conn(sa),
            reason,
            requests: sa.requests,
        }));
    }

    /// Rebuilds the timer heap when stale entries dominate it.
    fn compact_timers(&mut self) {
        let bound = self
            .config
            .limits
            .max_half_open
            .saturating_mul(2)
            .saturating_add(self.config.limits.max_pending_sends)
            .saturating_add(64);
        if self.timers.len() <= bound.saturating_mul(2) {
            return;
        }
        let old = std::mem::take(&mut self.timers);
        let mut sends = 0usize;
        for Reverse(t) in old {
            match &t.kind {
                TimerKind::Send(_) => {
                    sends = sends.saturating_add(1);
                    self.timers.push(Reverse(t));
                }
                TimerKind::Retransmit(..) | TimerKind::Expire(_) => {}
            }
        }
        self.pending_sends = sends;
        let live: Vec<(SaKey, Duration, Option<Duration>, u64)> = self
            .sas
            .keys()
            .filter_map(|k| {
                self.sas
                    .get(k)
                    .map(|s| (*k, s.expires, s.retransmit_due, s.generation))
            })
            .collect();
        for (k, expires, re, generation) in live {
            self.push_timer(expires, TimerKind::Expire(k));
            if let Some(due) = re {
                self.push_timer(due, TimerKind::Retransmit(k, generation));
            }
        }
    }

    fn rotate_cookie_secret(&mut self, now: Duration) {
        let Some(v2) = &self.persona.ikev2 else {
            return;
        };
        let period = Duration::from_secs(v2.cookies.secret_rotation_s);
        if now.saturating_sub(self.cookie_rotated) >= period {
            let fresh = Zeroizing::new(rsh_base::random_array::<32>(self.env.as_ref()));
            self.cookie_prev = Some(std::mem::replace(&mut self.cookie_secret, fresh));
            self.cookie_version = self.cookie_version.wrapping_add(1);
            self.cookie_rotated = now;
        }
    }

    /// A new exchange for `req`.
    pub(crate) fn new_sa(
        &self,
        req: &Req<'_>,
        key: SaKey,
        exchange_type: u8,
        stage: table::Stage,
    ) -> Sa {
        Sa {
            key,
            init: self.init_key(req, key.version),
            peer: req.peer,
            local: req.local,
            nat_t_port: req.nat_t_port,
            created: req.now,
            expires: req.now.saturating_add(self.lifetime()),
            requests: 1,
            exchange_type,
            stage,
            last_request: req.ike.to_vec(),
            last_response: None,
            last_extra: Vec::new(),
            initiated: 0,
            answered: false,
            retransmits_sent: 0,
            retransmit_due: None,
            generation: 0,
            amp: Amp {
                request_len: req.wire.len(),
                sent: 0,
            },
            ticket: None,
            v1: None,
            v2: None,
            established: false,
        }
    }

    /// Refreshes an existing exchange's per-request bookkeeping.
    pub(crate) fn refresh(&self, sa: &mut Sa, req: &Req<'_>) {
        sa.requests = sa.requests.saturating_add(1);
        let lifetime = match sa.key.version {
            IkeVersion::V2 => self
                .persona
                .ikev2
                .as_ref()
                .and_then(|p| p.auth.established_lifetime_ms),
            IkeVersion::V1 => self
                .persona
                .ikev1
                .as_ref()
                .and_then(|p| p.established_lifetime_ms),
        }
        .filter(|_| sa.established)
        .map_or_else(|| self.lifetime(), Duration::from_millis);
        sa.expires = req.now.saturating_add(lifetime);
        sa.amp = Amp {
            request_len: req.wire.len(),
            sent: 0,
        };
        sa.last_request = req.ike.to_vec();
        // Until this request is answered, a repeat of it gets nothing: the stored datagrams
        // answered an earlier one (they are still what a retransmission timer sends).
        sa.answered = false;
    }

    /// Answers a repeated request per the persona's duplicate policy.
    pub(crate) fn duplicate(&mut self, req: &Req<'_>, out: &mut Out, sa: &mut Sa) {
        match self.persona.duplicate_request {
            crate::persona::DuplicatePolicy::Ignore => {
                self.counters.drop(DropReason::Duplicate);
                out.outcome = "duplicate:ignored".into();
            }
            crate::persona::DuplicatePolicy::ResendLastResponse => {
                // What answered the repeated message; datagrams the responder sent of its own
                // accord with it (an XAUTH request) are only retransmitted on their timer.
                let mut all = sa.last_responses();
                all.truncate(all.len().saturating_sub(sa.initiated));
                if !sa.answered {
                    all.clear();
                }
                if all.is_empty() {
                    out.outcome = "duplicate:nothing_to_resend".into();
                    return;
                }
                let total: usize = all.iter().map(Vec::len).fold(0, usize::saturating_add);
                let limit = self.amp_limit(req.wire.len());
                if total > limit {
                    self.counters.drop(DropReason::Amplification);
                    self.emit(IkeEvent::Amplification(AmplificationEvent {
                        conn: self.sa_conn(sa),
                        request_len: req.wire.len(),
                        already_sent: 0,
                        withheld: total,
                        limit,
                    }));
                    out.outcome = "duplicate:withheld".into();
                    return;
                }
                // A repeated first message may come from another port of the same host.
                let any_port = match sa.key.version {
                    IkeVersion::V1 => self
                        .persona
                        .ikev1
                        .as_ref()
                        .and_then(|p| p.duplicate_first_any_port),
                    IkeVersion::V2 => None,
                }
                .unwrap_or(self.persona.duplicate_first_any_port);
                let peer = if any_port && sa.peer.ip() == req.peer.ip() {
                    req.peer
                } else {
                    sa.peer
                };
                for last in all {
                    self.count_sent(last.len());
                    out.responses.push(last.clone());
                    out.actions.push(Action::Send(Datagram {
                        local: sa.local,
                        peer,
                        bytes: last,
                    }));
                }
                out.outcome = "duplicate:resent".into();
            }
        }
    }

    /// Requests an authorization decision for `sa`.
    pub(crate) fn authorize(&mut self, out: &mut Out, sa: &mut Sa, credential: CapturedCredential) {
        let ticket = self.new_ticket();
        sa.ticket = Some(ticket);
        self.sas.set_ticket(ticket, sa.key);
        out.actions.push(Action::Authorize(Box::new(AuthRequest {
            ticket: AuthTicket(ticket),
            conn: self.sa_conn(sa),
            credential,
        })));
    }

    /// Takes an exchange out of the table for processing (indexes stay).
    pub(crate) fn take_sa(&mut self, key: &SaKey) -> Option<Sa> {
        self.sas.take(key)
    }

    /// Puts back an exchange taken with [`Responder::take_sa`].
    pub(crate) fn restore_sa(&mut self, sa: Sa) {
        self.sas.restore(sa);
    }

    /// Discards an exchange taken with [`Responder::take_sa`].
    pub(crate) fn discard_sa(&mut self, sa: Sa) {
        let key = sa.key;
        self.sas.restore(sa);
        self.sas.remove(&key);
    }

    pub(crate) fn init_key(&self, req: &Req<'_>, version: IkeVersion) -> InitKey {
        let mut message = [0u8; 32];
        for (dst, src) in message.iter_mut().zip(HashAlg::Sha256.digest(&[req.ike])) {
            *dst = src;
        }
        let mut peer = req.peer;
        if self.persona.duplicate_first_any_port {
            peer.set_port(0);
        }
        InitKey {
            peer,
            version,
            i_spi: req.msg.header.initiator_spi,
            message,
        }
    }
}

/// A copy of the message whose header length is the length it has, when that differs.
fn with_true_length(ike: &[u8]) -> Option<Vec<u8>> {
    let actual = u32::try_from(ike.len()).ok()?.to_be_bytes();
    if ike.get(24..28)? == actual {
        return None;
    }
    let mut copy = ike.to_vec();
    copy.get_mut(24..28)?.copy_from_slice(&actual);
    Some(copy)
}

/// Vendor identifiers of a message, in wire order.
pub(crate) fn client_vids(msg: &Message) -> Vec<Vec<u8>> {
    msg.payloads
        .iter()
        .filter_map(|p| match &p.body {
            Body::VendorId { data } => Some(data.clone()),
            _ => None,
        })
        .collect()
}

/// Notification types of a message, in wire order.
pub(crate) fn client_notifies(msg: &Message) -> Vec<u16> {
    msg.payloads
        .iter()
        .filter_map(|p| match &p.body {
            Body::Notify(n) => Some(n.notify_type),
            _ => None,
        })
        .collect()
}

/// Whether the message carries a certificate request.
pub(crate) fn has_certreq(msg: &Message) -> bool {
    msg.payloads
        .iter()
        .any(|p| matches!(p.body, Body::CertReq(_)))
}

/// A first unknown payload with the critical bit (IKEv2).
pub(crate) fn critical_unknown(msg: &Message) -> Option<u8> {
    critical_unknown_in(&msg.payloads)
}

/// [`critical_unknown`] for a payload list.
pub(crate) fn critical_unknown_in(payloads: &[Payload]) -> Option<u8> {
    payloads.iter().find_map(|p| {
        (p.critical()
            && matches!(p.body, Body::Raw { .. })
            && !codec::is_known_payload_type(IkeVersion::V2, p.payload_type))
        .then_some(p.payload_type)
    })
}

/// Printable identity.
pub(crate) fn id_text(id_type: u8, data: &[u8]) -> String {
    match (id_type, data.len()) {
        (1, 4) => {
            let b: [u8; 4] = data.try_into().unwrap_or([0; 4]);
            std::net::Ipv4Addr::from(b).to_string()
        }
        (5, 16) => {
            let b: [u8; 16] = data.try_into().unwrap_or([0; 16]);
            std::net::Ipv6Addr::from(b).to_string()
        }
        (9, _) => format!("dn:{}", hex::encode(data)),
        _ => match std::str::from_utf8(data) {
            Ok(s) if s.chars().all(|c| !c.is_control()) => s.to_owned(),
            _ => format!("hex:{}", hex::encode(data)),
        },
    }
}

/// Stable text of a proposal list, for hashing.
fn serde_json_like(p: &OfferedProposals) -> String {
    format!("{p:?}")
}

/// Payload types that a version requires in a message, missing ones reported.
pub(crate) fn missing(msg: &Message, required: &[u8]) -> Option<u8> {
    required.iter().copied().find(|t| {
        msg.find(*t)
            .is_none_or(|p| matches!(p.body, Body::Raw { .. }))
    })
}

/// Codec anomalies that make a message unusable for the state machine.
pub(crate) fn is_malformed(anomalies: &[Anomaly]) -> bool {
    anomalies.iter().any(|a| {
        !matches!(
            a.kind,
            codec::AnomalyKind::UnknownPayloadType {
                critical: false,
                ..
            }
        )
    })
}
