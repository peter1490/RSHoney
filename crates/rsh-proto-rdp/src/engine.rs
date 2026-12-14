//! The connection state machine: X.224 negotiation, TLS upgrade, CredSSP (in [`crate::nla`]),
//! MCS connect and domain sequence up to the Client Info PDU, licensing, and the persona's
//! ending.

use std::sync::Arc;
use std::time::Duration;

use rsh_base::{
    AuthDecision, AuthPolicy, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo, Env, Io,
    TlsUpgrader, TokenExchangeFactory,
};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::debug;

use crate::codec::gcc;
use crate::codec::mcs::{self, DomainPdu};
use crate::codec::rdp::{self, ClientInfo};
use crate::codec::reader::utf16le_strict;
use crate::codec::x224::{self, ConnectionRequestError, NegotiationResponse};
use crate::codec::{EncodeError, tpkt};
use crate::events::{
    CredentialSource, DisconnectReason, NegotiationResult, RdpEvent, RdpHandler, RdpSummary, Stage,
};
use crate::persona::{
    LicensingPersona, PersonaError, RdpPersona, RefPolicy, SecurityProtocol, SelectionOutcome,
    ServerBlock, UserChannel, ViolationAction, ViolationKind,
};

/// Errors that prevent serving at all (configuration problems, not attacker behaviour).
#[derive(Debug, Error)]
pub enum RdpError {
    /// The persona cannot be run by this engine.
    #[error(transparent)]
    Persona(#[from] PersonaError),
    /// The persona needs a building block the handler does not provide.
    #[error("the persona requires {0}, which the handler does not provide")]
    MissingService(&'static str),
}

/// Serves one RDP connection on `io` until it ends.
///
/// Everything the client does, including malformed input, ends in `Ok(summary)`; `Err` means
/// the persona or the handler is misconfigured and nothing was read.
pub async fn serve_connection(
    io: impl Io,
    conn: ConnInfo,
    persona: Arc<RdpPersona>,
    handler: Arc<dyn RdpHandler>,
    env: Arc<dyn Env>,
) -> Result<RdpSummary, RdpError> {
    persona.validate()?;
    let tls = handler.tls_upgrader();
    let tokens = handler.token_exchange();
    if persona.may_select_tls() && tls.is_none() {
        return Err(RdpError::MissingService("a TLS upgrader"));
    }
    if persona.may_select_nla() && tokens.is_none() {
        return Err(RdpError::MissingService("a token exchange factory"));
    }
    let auth = handler.auth_policy();
    let started = env.monotonic();
    let mut session = Session {
        io: Some(Box::new(io)),
        conn,
        persona: Arc::clone(&persona),
        handler,
        tls,
        tokens,
        auth,
        stage: Stage::ConnectionRequest,
        summary: RdpSummary {
            stage: Stage::ConnectionRequest,
            disconnect: DisconnectReason::PeerClosed,
            cookie: None,
            requested_protocols: None,
            negotiation: None,
            tls: None,
            credssp_client_version: None,
            credentials_captured: 0,
            authenticated_principal: None,
            client_name: None,
            client_build: None,
            anomalies: 0,
            duration_ms: 0,
        },
        client_src_ref: 0,
        selected: None,
        channels: None,
    };
    let total = Duration::from_millis(persona.timeouts.session_total_ms);
    let reason = match tokio::time::timeout(total, session.run()).await {
        Ok(Stop(reason)) => reason,
        Err(_) => DisconnectReason::Timeout,
    };
    session.finish(reason).await;
    let elapsed = env.monotonic().saturating_sub(started);
    session.summary.duration_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    Ok(session.summary)
}

/// Why the state machine stopped.
pub(crate) struct Stop(pub(crate) DisconnectReason);

pub(crate) type Flow<T> = Result<T, Stop>;

/// MCS channels assigned in the Connect Response.
#[derive(Clone, Debug)]
pub(crate) struct Channels {
    pub(crate) io: u16,
    pub(crate) statics: Vec<u16>,
    pub(crate) message: Option<u16>,
    pub(crate) user: u16,
}

impl Channels {
    fn contains(&self, id: u16) -> bool {
        id == self.io || id == self.user || self.message == Some(id) || self.statics.contains(&id)
    }
}

pub(crate) struct Session {
    pub(crate) io: Option<BoxedIo>,
    pub(crate) conn: ConnInfo,
    pub(crate) persona: Arc<RdpPersona>,
    pub(crate) handler: Arc<dyn RdpHandler>,
    pub(crate) tls: Option<Arc<dyn TlsUpgrader>>,
    pub(crate) tokens: Option<Arc<dyn TokenExchangeFactory>>,
    pub(crate) auth: Arc<dyn AuthPolicy>,
    pub(crate) stage: Stage,
    pub(crate) summary: RdpSummary,
    pub(crate) client_src_ref: u16,
    pub(crate) selected: Option<SecurityProtocol>,
    pub(crate) channels: Option<Channels>,
}

fn encode_failure(e: EncodeError) -> Stop {
    Stop(DisconnectReason::Io {
        error: e.to_string(),
    })
}

fn non_empty(s: &str) -> Option<String> {
    (!s.is_empty()).then(|| s.to_owned())
}

const EXCERPT_LEN: usize = 64;

impl Session {
    // ---------------------------------------------------------------------------------------
    // Plumbing
    // ---------------------------------------------------------------------------------------

    pub(crate) fn emit(&mut self, event: RdpEvent) {
        match &event {
            RdpEvent::Credential { .. } => {
                self.summary.credentials_captured =
                    self.summary.credentials_captured.saturating_add(1);
            }
            RdpEvent::Anomaly { .. } => {
                self.summary.anomalies = self.summary.anomalies.saturating_add(1);
            }
            _ => {}
        }
        self.handler.on_event(&self.conn, event);
    }

    pub(crate) fn anomaly(&mut self, kind: &str, detail: impl Into<String>, excerpt: &[u8]) {
        let excerpt = excerpt
            .get(..excerpt.len().min(EXCERPT_LEN))
            .unwrap_or(&[])
            .to_vec();
        self.emit(RdpEvent::Anomaly {
            stage: self.stage,
            kind: kind.to_owned(),
            detail: detail.into(),
            excerpt,
        });
    }

    pub(crate) async fn read_exact(&mut self, buf: &mut [u8], timeout_ms: u64) -> Flow<()> {
        let Some(io) = self.io.as_mut() else {
            return Err(Stop(DisconnectReason::PeerClosed));
        };
        match tokio::time::timeout(Duration::from_millis(timeout_ms), io.read_exact(buf)).await {
            Err(_) => Err(Stop(DisconnectReason::Timeout)),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                Err(Stop(DisconnectReason::PeerClosed))
            }
            Ok(Err(e)) => Err(Stop(DisconnectReason::Io {
                error: e.to_string(),
            })),
            Ok(Ok(_)) => Ok(()),
        }
    }

    pub(crate) async fn write(&mut self, bytes: &[u8]) -> Flow<()> {
        let Some(io) = self.io.as_mut() else {
            return Err(Stop(DisconnectReason::PeerClosed));
        };
        let res = async {
            io.write_all(bytes).await?;
            io.flush().await
        }
        .await;
        res.map_err(|e| {
            Stop(DisconnectReason::Io {
                error: e.to_string(),
            })
        })
    }

    async fn send_tpkt(&mut self, tpdu: &[u8]) -> Flow<()> {
        let pkt = tpkt::encode(tpdu).map_err(encode_failure)?;
        self.write(&pkt).await
    }

    async fn send_mcs(&mut self, pdu: &[u8]) -> Flow<()> {
        self.send_tpkt(&x224::encode_data(pdu)).await
    }

    async fn send_on_io_channel(&mut self, data: &[u8]) -> Flow<()> {
        let io_channel = self
            .channels
            .as_ref()
            .map_or(self.persona.mcs.network.io_channel_id, |c| c.io);
        let pdu =
            mcs::encode_send_data_indication(self.persona.mcs.server_initiator, io_channel, data)
                .map_err(encode_failure)?;
        self.send_mcs(&pdu).await
    }

    async fn read_tpkt(&mut self, timeout_ms: u64) -> Flow<Vec<u8>> {
        let mut header = [0u8; tpkt::HEADER_LEN];
        self.read_exact(&mut header, timeout_ms).await?;
        let total = match tpkt::parse_header(header) {
            Ok(n) => n,
            Err(e) => {
                let kind = if header[0] == tpkt::VERSION {
                    ViolationKind::BadTpktLength
                } else {
                    ViolationKind::NotTpkt
                };
                return Err(self.violation(kind, e.to_string(), &header).await);
            }
        };
        let mut payload = vec![0u8; total.saturating_sub(tpkt::HEADER_LEN)];
        self.read_exact(&mut payload, timeout_ms).await?;
        Ok(payload)
    }

    /// Records a violation, plays the persona's reaction, and returns the stop reason.
    pub(crate) async fn violation(
        &mut self,
        kind: ViolationKind,
        detail: impl Into<String>,
        excerpt: &[u8],
    ) -> Stop {
        let detail = detail.into();
        debug!(?kind, %detail, "rdp protocol violation");
        let name = serde_json_name(kind);
        self.anomaly(&name, detail, excerpt);
        match self.persona.violations.action(kind) {
            ViolationAction::Close => {}
            ViolationAction::Hang => self.hang().await,
            ViolationAction::X224Disconnect { reason } => {
                let tpdu = x224::encode_disconnect_request(
                    self.client_src_ref,
                    self.persona.x224.confirm_src_ref,
                    reason,
                );
                let _ = self.send_tpkt(&tpdu).await;
            }
            ViolationAction::McsDisconnect { reason } => {
                let _ = self
                    .send_mcs(&mcs::encode_disconnect_provider_ultimatum(reason))
                    .await;
            }
        }
        Stop(DisconnectReason::ProtocolViolation { violation: kind })
    }

    /// Reads and discards until the peer closes or the hang timeout elapses.
    async fn hang(&mut self) {
        let Some(io) = self.io.as_mut() else {
            return;
        };
        let deadline = Duration::from_millis(self.persona.timeouts.hang_ms);
        let _ = tokio::time::timeout(deadline, async {
            let mut sink = [0u8; 1024];
            loop {
                match io.read(&mut sink).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        })
        .await;
    }

    async fn finish(&mut self, reason: DisconnectReason) {
        debug!(?reason, stage = ?self.stage, "rdp connection ends");
        self.summary.stage = self.stage;
        self.summary.disconnect = reason.clone();
        self.emit(RdpEvent::Disconnect {
            stage: self.stage,
            reason,
        });
        if let Some(mut io) = self.io.take() {
            let t = Duration::from_millis(self.persona.timeouts.shutdown_ms);
            let _ = tokio::time::timeout(t, io.shutdown()).await;
        }
    }

    // ---------------------------------------------------------------------------------------
    // Stages
    // ---------------------------------------------------------------------------------------

    async fn run(&mut self) -> Stop {
        match self.stages().await {
            Ok(()) => Stop(DisconnectReason::SessionEnded),
            Err(stop) => stop,
        }
    }

    async fn stages(&mut self) -> Flow<()> {
        let protocol = self.connection_request().await?;
        self.tls_upgrade().await?;
        let principal = if protocol.is_nla() {
            let principal = self.credssp().await?;
            if protocol == SecurityProtocol::HybridEx {
                self.early_user_authorization().await?;
            }
            Some(principal)
        } else {
            None
        };
        self.mcs_connect().await?;
        let accepted = self.mcs_domain(principal.as_deref()).await?;
        self.licensing().await?;
        self.ending(accepted).await
    }

    async fn connection_request(&mut self) -> Flow<SecurityProtocol> {
        self.stage = Stage::ConnectionRequest;
        let persona = Arc::clone(&self.persona);
        let payload = self
            .read_tpkt(persona.timeouts.connection_request_ms)
            .await?;
        let request = match x224::parse_connection_request(&payload) {
            Ok(r) => r,
            Err(e) => {
                let (kind, err) = match e {
                    ConnectionRequestError::Tpdu(err)
                        if x224::tpdu_code(&payload) != Some(x224::TPDU_CONNECTION_REQUEST) =>
                    {
                        (ViolationKind::UnexpectedTpdu, err)
                    }
                    ConnectionRequestError::Tpdu(err) => (ViolationKind::BadConnectionRequest, err),
                    ConnectionRequestError::Negotiation(err) => {
                        (ViolationKind::BadNegotiationRequest, err)
                    }
                };
                return Err(self.violation(kind, err.to_string(), &payload).await);
            }
        };
        self.client_src_ref = request.src_ref;
        self.summary.cookie.clone_from(&request.cookie);
        let requested = request.negotiation.as_ref().map(|n| n.requested_protocols);
        self.summary.requested_protocols = requested;
        let outcome = persona
            .negotiation
            .select(request.negotiation.as_ref())
            .clone();
        let cookie = request.cookie.clone();
        self.emit(RdpEvent::ConnectionRequest {
            raw: payload,
            request,
        });
        if let Some(user) = cookie {
            self.emit(RdpEvent::Credential {
                source: CredentialSource::CookieHint,
                credential: CapturedCredential {
                    mechanism: "rdp-cookie".to_owned(),
                    username: Some(user),
                    domain: None,
                    workstation: None,
                    secret: CapturedSecret::None,
                },
                decision: None,
            });
        }

        let x = &persona.x224;
        let dst_ref = match x.confirm_dst_ref {
            RefPolicy::EchoClientSourceRef => self.client_src_ref,
            RefPolicy::Fixed { value } => value,
        };
        let (response, result) = match outcome {
            SelectionOutcome::Select { protocol, flags } => {
                let flags = flags.unwrap_or(persona.negotiation.response_flags);
                (
                    Some(NegotiationResponse::Selected {
                        flags,
                        protocol: protocol.bit(),
                    }),
                    NegotiationResult::Selected { protocol, flags },
                )
            }
            SelectionOutcome::Fail { code } => (
                Some(NegotiationResponse::Failure {
                    flags: persona.negotiation.failure_flags,
                    code,
                }),
                NegotiationResult::Failed { code },
            ),
            SelectionOutcome::Disconnect => (None, NegotiationResult::Refused),
        };
        self.summary.negotiation = Some(result.clone());
        self.emit(RdpEvent::Negotiation {
            requested_protocols: requested,
            result: result.clone(),
        });
        if let Some(neg) = response {
            let cc = x224::encode_connection_confirm(
                dst_ref,
                x.confirm_src_ref,
                x.confirm_class_option,
                Some(&neg),
            );
            self.send_tpkt(&cc).await?;
        }
        match result {
            NegotiationResult::Selected { protocol, .. } => {
                self.selected = Some(protocol);
                Ok(protocol)
            }
            NegotiationResult::Failed { code } => {
                Err(Stop(DisconnectReason::NegotiationFailed { code }))
            }
            NegotiationResult::Refused => Err(Stop(DisconnectReason::Refused)),
        }
    }

    async fn tls_upgrade(&mut self) -> Flow<()> {
        self.stage = Stage::Tls;
        let (Some(upgrader), Some(io)) = (self.tls.clone(), self.io.take()) else {
            return Err(Stop(DisconnectReason::TlsFailed));
        };
        let conn = self.conn.clone();
        let t = Duration::from_millis(self.persona.timeouts.tls_handshake_ms);
        match tokio::time::timeout(t, upgrader.upgrade(io, &conn)).await {
            Ok(Ok((io, tls))) => {
                self.io = Some(io);
                self.conn.tls = Some(tls.clone());
                self.summary.tls = Some(tls.clone());
                self.emit(RdpEvent::TlsEstablished { tls });
                Ok(())
            }
            Ok(Err(e)) => {
                self.emit(RdpEvent::TlsFailed { error: e.0 });
                Err(Stop(DisconnectReason::TlsFailed))
            }
            Err(_) => {
                self.emit(RdpEvent::TlsFailed {
                    error: "handshake timeout".to_owned(),
                });
                Err(Stop(DisconnectReason::Timeout))
            }
        }
    }

    async fn early_user_authorization(&mut self) -> Flow<()> {
        self.stage = Stage::EarlyUserAuthorization;
        let result = self.persona.early_user_authorization.accepted_result;
        self.write(&result.to_le_bytes()).await?;
        self.emit(RdpEvent::EarlyUserAuthorization { result });
        if result != 0 {
            return Err(Stop(DisconnectReason::AuthorizationDenied));
        }
        Ok(())
    }

    async fn read_mcs_payload(&mut self, bad: ViolationKind) -> Flow<Vec<u8>> {
        let payload = self.read_tpkt(self.persona.timeouts.mcs_message_ms).await?;
        match x224::parse_data(&payload) {
            Ok(data) => Ok(data.to_vec()),
            Err(e) => {
                let kind = if x224::tpdu_code(&payload) == Some(x224::TPDU_DATA) {
                    bad
                } else {
                    ViolationKind::UnexpectedTpdu
                };
                Err(self.violation(kind, e.to_string(), &payload).await)
            }
        }
    }

    async fn mcs_connect(&mut self) -> Flow<()> {
        self.stage = Stage::McsConnect;
        let persona = Arc::clone(&self.persona);
        let data = self
            .read_mcs_payload(ViolationKind::BadMcsConnectInitial)
            .await?;
        let bad = ViolationKind::BadMcsConnectInitial;
        let ci = match mcs::parse_connect_initial(&data) {
            Ok(ci) => ci,
            Err(e) => return Err(self.violation(bad, e.to_string(), &data).await),
        };
        let parsed = gcc::parse_conference_create_request(&ci.user_data)
            .and_then(|req| Ok((req.h221_key, gcc::parse_client_data(req.user_data)?)));
        let (h221_key, cd) = match parsed {
            Ok(v) => v,
            Err(e) => return Err(self.violation(bad, e.to_string(), &ci.user_data).await),
        };
        let h221 = String::from_utf8_lossy(&h221_key).into_owned();
        if let Some(core) = &cd.core {
            self.summary.client_name = Some(core.client_name.clone());
            self.summary.client_build = Some(core.client_build);
        }
        for o in &cd.oddities {
            self.anomaly("client_data", o.clone(), &[]);
        }
        let core_selected = cd.core.as_ref().map(|c| c.server_selected_protocol);
        let message_requested = cd.message_channel_flags.is_some();
        let multitransport_requested = cd.multitransport_flags.is_some();
        let static_requested = cd.network.as_ref().map_or(0, |n| n.channels.len());
        self.emit(RdpEvent::ClientData {
            connect_initial: Box::new(ci),
            h221_key: h221,
            data: Box::new(cd),
        });
        if h221_key != gcc::H221_CLIENT_KEY {
            return Err(self.violation(bad, "unexpected H.221 key", &h221_key).await);
        }
        let Some(server_selected) = core_selected else {
            return Err(self.violation(bad, "no client core data", &[]).await);
        };
        let selected_bit = self.selected.map_or(0, SecurityProtocol::bit);
        if let Some(ssp) = server_selected
            && ssp != selected_bit
        {
            let detail = format!("client says 0x{ssp:x}, negotiated 0x{selected_bit:x}");
            return Err(self
                .violation(ViolationKind::SelectedProtocolMismatch, detail, &[])
                .await);
        }

        // Channel numbering.
        let m = &persona.mcs;
        let io_channel = m.network.io_channel_id;
        let count = static_requested.min(usize::from(m.network.max_static_channels));
        let mut next = io_channel.saturating_add(1);
        let mut statics = Vec::with_capacity(count);
        for _ in 0..count {
            statics.push(next);
            next = next.saturating_add(1);
        }
        let message = (m.message_channel && message_requested).then(|| {
            let id = next;
            next = next.saturating_add(1);
            id
        });
        let user = match m.user_channel {
            UserChannel::AfterChannels => next,
            UserChannel::Fixed { value } => value,
        };
        let channels = Channels {
            io: io_channel,
            statics,
            message,
            user,
        };

        let mut blocks = Vec::new();
        for block in &m.block_order {
            let r = match block {
                ServerBlock::Core => gcc::put_server_core(
                    &mut blocks,
                    m.core.version,
                    m.core
                        .echo_requested_protocols
                        .then_some(self.summary.requested_protocols.unwrap_or(0)),
                    m.core.early_capability_flags,
                ),
                ServerBlock::Security => gcc::put_server_security(
                    &mut blocks,
                    m.security.encryption_method,
                    m.security.encryption_level,
                ),
                ServerBlock::Network => gcc::put_server_network(
                    &mut blocks,
                    channels.io,
                    &channels.statics,
                    m.network.pad_odd_channel_count,
                ),
                ServerBlock::MessageChannel => match channels.message {
                    Some(id) => gcc::put_server_message_channel(&mut blocks, id),
                    None => Ok(()),
                },
                ServerBlock::Multitransport => match m.multitransport_flags {
                    Some(flags) if multitransport_requested => {
                        gcc::put_server_multitransport(&mut blocks, flags)
                    }
                    _ => Ok(()),
                },
            };
            r.map_err(encode_failure)?;
        }
        let mut key = [0u8; 4];
        for (dst, src) in key.iter_mut().zip(m.gcc.h221_key.bytes()) {
            *dst = src;
        }
        let gcc_bytes = gcc::encode_conference_create_response(&gcc::ConferenceCreateResponse {
            node_id: m.gcc.node_id,
            tag: m.gcc.tag,
            result: m.gcc.result,
            h221_key: key,
            connect_pdu_length: m.gcc.connect_pdu_length,
            user_data: &blocks,
        })
        .map_err(encode_failure)?;
        let response = mcs::encode_connect_response(
            m.result,
            m.called_connect_id,
            &m.domain_parameters,
            &gcc_bytes,
            m.ber_length_form,
        )
        .map_err(encode_failure)?;
        self.channels = Some(channels);
        self.send_mcs(&response).await
    }

    /// Erect Domain, Attach User and Channel Joins, until the Client Info PDU. Returns whether
    /// the credential was accepted.
    async fn mcs_domain(&mut self, nla_principal: Option<&str>) -> Flow<bool> {
        self.stage = Stage::McsDomain;
        let persona = Arc::clone(&self.persona);
        let m = &persona.mcs;
        let Some(channels) = self.channels.clone() else {
            return Err(Stop(DisconnectReason::PeerClosed));
        };
        let mut count: u32 = 0;
        loop {
            count = count.saturating_add(1);
            if count > persona.limits.max_mcs_pdus {
                return Err(self
                    .violation(ViolationKind::LimitExceeded, "too many MCS PDUs", &[])
                    .await);
            }
            let data = self
                .read_mcs_payload(ViolationKind::BadMcsDomainPdu)
                .await?;
            let pdu = match mcs::parse_domain_pdu(&data) {
                Ok(p) => p,
                Err(e) => {
                    return Err(self
                        .violation(ViolationKind::BadMcsDomainPdu, e.to_string(), &data)
                        .await);
                }
            };
            match pdu {
                DomainPdu::ErectDomainRequest { .. } => {}
                DomainPdu::AttachUserRequest => {
                    let result = m.attach_user_result;
                    let confirm = mcs::encode_attach_user_confirm(
                        result,
                        (result == 0).then_some(channels.user),
                    );
                    self.send_mcs(&confirm).await?;
                    if result != 0 {
                        return Err(Stop(DisconnectReason::Refused));
                    }
                }
                DomainPdu::ChannelJoinRequest {
                    initiator,
                    channel_id,
                } => {
                    if initiator != channels.user {
                        self.anomaly(
                            "channel_join_initiator",
                            format!("initiator {initiator}, assigned {}", channels.user),
                            &data,
                        );
                    }
                    let known = channels.contains(channel_id);
                    let result = if known {
                        0
                    } else {
                        m.join_unknown_channel_result
                    };
                    let confirm = mcs::encode_channel_join_confirm(
                        result,
                        initiator,
                        channel_id,
                        (result == 0).then_some(channel_id),
                    );
                    self.send_mcs(&confirm).await?;
                }
                DomainPdu::SendDataRequest {
                    channel_id,
                    data: user_data,
                    ..
                } if channel_id == channels.io => {
                    let user_data = user_data.to_vec();
                    return self.client_info(&user_data, nla_principal).await;
                }
                DomainPdu::SendDataRequest { channel_id, .. } => {
                    let detail = format!("send data on channel {channel_id} before Client Info");
                    return Err(self
                        .violation(ViolationKind::UnexpectedMcsPdu, detail, &data)
                        .await);
                }
                DomainPdu::DisconnectProviderUltimatum { reason } => {
                    return Err(Stop(DisconnectReason::ClientDisconnected { reason }));
                }
                DomainPdu::Other { choice } => {
                    let detail = format!("DomainMCSPDU choice {choice}");
                    return Err(self
                        .violation(ViolationKind::UnexpectedMcsPdu, detail, &data)
                        .await);
                }
            }
        }
    }

    async fn client_info(&mut self, data: &[u8], nla_principal: Option<&str>) -> Flow<bool> {
        let bad = ViolationKind::BadClientInfo;
        let (header, body) = match rdp::parse_security_header(data) {
            Ok(v) => v,
            Err(e) => return Err(self.violation(bad, e.to_string(), data).await),
        };
        if header.flags & rdp::sec::INFO_PKT == 0 {
            let (kind, detail) = if header.flags & rdp::sec::EXCHANGE_PKT != 0 {
                (
                    ViolationKind::UnexpectedMcsPdu,
                    "Security Exchange PDU under enhanced security",
                )
            } else {
                (bad, "expected Client Info PDU")
            };
            return Err(self.violation(kind, detail, data).await);
        }
        if header.flags & rdp::sec::ENCRYPT != 0 {
            return Err(self
                .violation(bad, "encrypted Client Info under enhanced security", data)
                .await);
        }
        let info = match rdp::parse_client_info(body) {
            Ok(i) => i,
            Err(e) => return Err(self.violation(bad, e.to_string(), data).await),
        };
        for o in &info.oddities {
            self.anomaly("client_info", o.clone(), &[]);
        }
        let credential = self.client_info_credential(&info);
        self.emit(RdpEvent::ClientInfo {
            info: Box::new(info),
        });
        let (decision, accepted) = match nla_principal {
            // Already authenticated by CredSSP: the Client Info PDU is informational.
            Some(_) => (None, true),
            None => {
                let decision = self
                    .auth
                    .check(&self.conn, crate::SERVICE, &credential)
                    .await;
                if let AuthDecision::Accept { principal } = &decision {
                    self.summary.authenticated_principal = Some(principal.clone());
                }
                let accepted = matches!(decision, AuthDecision::Accept { .. });
                (Some(decision), accepted)
            }
        };
        self.emit(RdpEvent::Credential {
            source: CredentialSource::ClientInfo,
            credential,
            decision,
        });
        Ok(accepted)
    }

    fn client_info_credential(&self, info: &ClientInfo) -> CapturedCredential {
        let secret = if !info.password_present {
            CapturedSecret::None
        } else if info.is_unicode() {
            match utf16le_strict(&info.password) {
                Some(password) => CapturedSecret::Plaintext { password },
                None => CapturedSecret::PlaintextBytes {
                    password: info.password.clone(),
                },
            }
        } else {
            match String::from_utf8(info.password.clone()) {
                Ok(password) => CapturedSecret::Plaintext { password },
                Err(e) => CapturedSecret::PlaintextBytes {
                    password: e.into_bytes(),
                },
            }
        };
        CapturedCredential {
            mechanism: "rdp-client-info".to_owned(),
            username: non_empty(&info.user_name),
            domain: non_empty(&info.domain),
            workstation: self.summary.client_name.clone(),
            secret,
        }
    }

    async fn licensing(&mut self) -> Flow<()> {
        self.stage = Stage::Licensing;
        if let LicensingPersona::ErrorAlert(alert) = &self.persona.licensing {
            let pdu = rdp::encode_license_error(alert);
            self.send_on_io_channel(&pdu).await?;
        }
        Ok(())
    }

    async fn ending(&mut self, accepted: bool) -> Flow<()> {
        let persona = Arc::clone(&self.persona);
        let ending = if accepted {
            persona.endings.accepted
        } else {
            persona.endings.rejected
        };
        if let Some(code) = ending.error_info {
            let pdu = rdp::encode_share_data(
                &persona.mcs.share,
                rdp::PDUTYPE2_SET_ERROR_INFO,
                &code.to_le_bytes(),
            )
            .ok_or_else(|| encode_failure(EncodeError("share data pdu")))?;
            self.send_on_io_channel(&pdu).await?;
        }
        if let Some(reason) = ending.disconnect_reason {
            self.send_mcs(&mcs::encode_disconnect_provider_ultimatum(reason))
                .await?;
        }
        self.stage = Stage::Finished;
        Ok(())
    }
}

/// The snake_case name of a violation kind, as used in anomaly events.
fn serde_json_name(kind: ViolationKind) -> String {
    match kind {
        ViolationKind::NotTpkt => "not_tpkt",
        ViolationKind::BadTpktLength => "bad_tpkt_length",
        ViolationKind::BadConnectionRequest => "bad_connection_request",
        ViolationKind::BadNegotiationRequest => "bad_negotiation_request",
        ViolationKind::UnexpectedTpdu => "unexpected_tpdu",
        ViolationKind::BadCredsspMessage => "bad_credssp_message",
        ViolationKind::BadMcsConnectInitial => "bad_mcs_connect_initial",
        ViolationKind::SelectedProtocolMismatch => "selected_protocol_mismatch",
        ViolationKind::BadMcsDomainPdu => "bad_mcs_domain_pdu",
        ViolationKind::UnexpectedMcsPdu => "unexpected_mcs_pdu",
        ViolationKind::BadClientInfo => "bad_client_info",
        ViolationKind::LimitExceeded => "limit_exceeded",
    }
    .to_owned()
}
