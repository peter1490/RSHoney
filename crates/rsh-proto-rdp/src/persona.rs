//! [`RdpPersona`]: everything an RDP client can observe about the server, as data.
//!
//! The engine holds no product defaults. Banners, flag bytes, version numbers, channel numbering,
//! error codes, timeouts and the reaction to each protocol violation all come from here. A
//! persona describes one Windows build in one configuration (for example "Server 2019, NLA
//! required"); fixtures under `tests/fixtures/` are illustrative only.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::codec::ber::LengthForm;
use crate::codec::credssp::TsRequestEncoding;
use crate::codec::mcs::DomainParameters;
use crate::codec::rdp::{LicenseErrorAlert, ShareDataHeader};
use crate::codec::x224::NegotiationRequest;

/// The complete observable behaviour of one RDP server build and configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RdpPersona {
    /// Identifier of the descriptor (and, in its source file, where it was captured).
    pub descriptor: String,
    pub x224: X224Persona,
    pub negotiation: NegotiationPersona,
    pub credssp: CredSspPersona,
    pub early_user_authorization: EarlyUserAuthorizationPersona,
    pub mcs: McsPersona,
    pub licensing: LicensingPersona,
    pub endings: EndingsPersona,
    pub timeouts: TimeoutsPersona,
    pub limits: LimitsPersona,
    pub violations: ViolationsPersona,
}

/// X.224 Connection Confirm fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct X224Persona {
    /// Destination reference written in the Connection Confirm.
    pub confirm_dst_ref: RefPolicy,
    /// Source reference written in the Connection Confirm.
    pub confirm_src_ref: u16,
    /// Class and options byte of the Connection Confirm.
    pub confirm_class_option: u8,
}

/// How a reference field is filled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum RefPolicy {
    /// Copy the client's source reference: `{ mode: echo_client_source_ref }`.
    EchoClientSourceRef,
    /// A constant: `{ mode: fixed, value: 0 }`.
    Fixed {
        /// The reference.
        value: u16,
    },
}

/// A security protocol of `RDP_NEG_REQ` / `RDP_NEG_RSP`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityProtocol {
    /// `PROTOCOL_SSL` (TLS).
    Ssl,
    /// `PROTOCOL_HYBRID` (CredSSP).
    Hybrid,
    /// `PROTOCOL_RDSTLS`.
    Rdstls,
    /// `PROTOCOL_HYBRID_EX` (CredSSP with Early User Authorization Result).
    HybridEx,
    /// `PROTOCOL_RDSAAD`.
    Rdsaad,
}

impl SecurityProtocol {
    /// All variants, in bit order.
    pub const ALL: [Self; 5] = [
        Self::Ssl,
        Self::Hybrid,
        Self::Rdstls,
        Self::HybridEx,
        Self::Rdsaad,
    ];

    /// The protocol's bit in `requestedProtocols` / `selectedProtocol`.
    pub const fn bit(self) -> u32 {
        match self {
            Self::Ssl => 0x01,
            Self::Hybrid => 0x02,
            Self::Rdstls => 0x04,
            Self::HybridEx => 0x08,
            Self::Rdsaad => 0x10,
        }
    }

    /// Whether this engine can carry the protocol after selecting it.
    pub const fn implemented(self) -> bool {
        matches!(self, Self::Ssl | Self::Hybrid | Self::HybridEx)
    }

    /// Whether the protocol runs CredSSP.
    pub const fn is_nla(self) -> bool {
        matches!(self, Self::Hybrid | Self::HybridEx)
    }
}

/// Security protocol selection: an ordered rule list, first match wins.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NegotiationPersona {
    /// `RDP_NEG_RSP` flags when a rule does not override them.
    pub response_flags: u8,
    /// Flags byte of `RDP_NEG_FAILURE`.
    pub failure_flags: u8,
    /// Rules evaluated in order against the client's `RDP_NEG_REQ`.
    pub rules: Vec<SelectionRule>,
    /// Outcome when no rule matches.
    pub otherwise: SelectionOutcome,
    /// Outcome when the Connection Request carries no `RDP_NEG_REQ` at all.
    pub without_negotiation_request: SelectionOutcome,
}

impl NegotiationPersona {
    /// The outcome for a client request.
    pub fn select(&self, request: Option<&NegotiationRequest>) -> &SelectionOutcome {
        let Some(request) = request else {
            return &self.without_negotiation_request;
        };
        self.rules
            .iter()
            .find(|r| r.when.matches(request))
            .map_or(&self.otherwise, |r| &r.then)
    }

    fn outcomes(&self) -> impl Iterator<Item = &SelectionOutcome> {
        self.rules
            .iter()
            .map(|r| &r.then)
            .chain([&self.otherwise, &self.without_negotiation_request])
    }
}

/// One selection rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionRule {
    /// Condition on the request.
    #[serde(default)]
    pub when: RequestMatch,
    /// What the server answers.
    pub then: SelectionOutcome,
}

/// A condition on `RDP_NEG_REQ`. All given conditions must hold; an empty matcher matches
/// every request.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestMatch {
    /// Every listed protocol is requested.
    #[serde(default)]
    pub all_of: Vec<SecurityProtocol>,
    /// At least one listed protocol is requested (ignored when empty).
    #[serde(default)]
    pub any_of: Vec<SecurityProtocol>,
    /// No listed protocol is requested.
    #[serde(default)]
    pub none_of: Vec<SecurityProtocol>,
    /// `requestedProtocols` is exactly zero (standard RDP security only).
    #[serde(default)]
    pub only_standard_security: bool,
    /// Request flags that must all be set.
    #[serde(default)]
    pub request_flags_all: u8,
}

impl RequestMatch {
    /// Whether `req` satisfies the condition.
    pub fn matches(&self, req: &NegotiationRequest) -> bool {
        let bits = req.requested_protocols;
        self.all_of.iter().all(|p| bits & p.bit() != 0)
            && (self.any_of.is_empty() || self.any_of.iter().any(|p| bits & p.bit() != 0))
            && self.none_of.iter().all(|p| bits & p.bit() == 0)
            && (!self.only_standard_security || bits == 0)
            && req.flags & self.request_flags_all == self.request_flags_all
    }
}

/// The server's answer to a Connection Request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum SelectionOutcome {
    /// `RDP_NEG_RSP` selecting `protocol`.
    Select {
        protocol: SecurityProtocol,
        /// Overrides [`NegotiationPersona::response_flags`].
        #[serde(default)]
        flags: Option<u8>,
    },
    /// `RDP_NEG_FAILURE` with `code`, then close.
    Fail { code: u32 },
    /// Close without answering.
    Disconnect,
}

/// CredSSP (NLA) behaviour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredSspPersona {
    /// Highest CredSSP version the server implements.
    pub server_version: u32,
    /// Version written in server `TSRequest` messages.
    pub reply_version: ReplyVersion,
    /// Lowest client version accepted.
    pub min_client_version: u32,
    /// Accept raw NTLMSSP tokens in `negoTokens`.
    pub accept_raw_ntlm: bool,
    /// Accept SPNEGO tokens in `negoTokens`.
    pub accept_spnego: bool,
    /// Client versions to which a failure is reported with `errorCode`; other clients are
    /// disconnected without it.
    pub error_code_client_versions: Vec<u32>,
    /// DER encoding of server messages.
    pub encoding: TsRequestEncoding,
    /// Client version below [`Self::min_client_version`].
    pub on_unsupported_version: CredSspFailure,
    /// First token is neither NTLMSSP nor SPNEGO, or its kind is not accepted.
    pub on_unsupported_mechanism: CredSspFailure,
    /// The account was rejected by the policy.
    pub on_rejected_account: CredSspFailure,
    /// The token exchange failed (malformed or out-of-sequence token).
    pub on_token_failure: CredSspFailure,
    /// `pubKeyAuth` missing, undecryptable or not matching the server key.
    pub on_binding_failure: CredSspFailure,
    /// `authInfo` missing, undecryptable or malformed.
    pub on_bad_credentials: CredSspFailure,
}

/// Version field of server `TSRequest` messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplyVersion {
    /// Always [`CredSspPersona::server_version`].
    Server,
    /// The lower of the client's and the server's version.
    Negotiated,
}

impl CredSspPersona {
    /// The version written in replies to a client that sent `client_version`.
    pub fn advertised_version(&self, client_version: u32) -> u32 {
        match self.reply_version {
            ReplyVersion::Server => self.server_version,
            ReplyVersion::Negotiated => self.server_version.min(client_version),
        }
    }

    /// The version both sides act on.
    pub fn effective_version(&self, client_version: u32) -> u32 {
        client_version.min(self.advertised_version(client_version))
    }
}

/// How one CredSSP failure is reported before the connection is closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredSspFailure {
    /// NTSTATUS sent in `errorCode` to clients listed in
    /// [`CredSspPersona::error_code_client_versions`]; `None` closes silently.
    pub error_code: Option<u32>,
}

/// Early User Authorization Result PDU (only when `HYBRID_EX` was selected).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EarlyUserAuthorizationPersona {
    /// Result sent after an accepted CredSSP exchange (`0` = `AUTHZ_SUCCESS`, `5` =
    /// `AUTHZ_ACCESS_DENIED`). A non-zero value is followed by a close.
    pub accepted_result: u32,
}

/// Server data block kinds of the MCS Connect Response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerBlock {
    Core,
    Security,
    Network,
    MessageChannel,
    Multitransport,
}

/// MCS connect and domain behaviour (non-NLA path, and after NLA).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McsPersona {
    /// Connect-Response `result`.
    pub result: u8,
    /// Connect-Response `calledConnectId`.
    pub called_connect_id: u32,
    /// Connect-Response `domainParameters`.
    pub domain_parameters: DomainParameters,
    /// BER length form of the Connect-Response tag and `userData`.
    pub ber_length_form: LengthForm,
    pub gcc: GccPersona,
    /// Server data blocks, in emission order. `message_channel` and `multitransport` are
    /// emitted only when the client sent the corresponding block.
    pub block_order: Vec<ServerBlock>,
    pub core: ServerCorePersona,
    pub security: ServerSecurityPersona,
    pub network: ServerNetworkPersona,
    /// Answer a client `CS_MCS_MSGCHANNEL` with a message channel.
    pub message_channel: bool,
    /// `SC_MULTITRANSPORT` flags, sent when the client sent `CS_MULTITRANSPORT`.
    pub multitransport_flags: Option<u32>,
    /// MCS user channel assigned by Attach User Confirm.
    pub user_channel: UserChannel,
    /// Initiator of server Send Data Indications (the server's own MCS user).
    pub server_initiator: u16,
    /// Attach User Confirm result.
    pub attach_user_result: u8,
    /// Channel Join Confirm result for a channel that was never assigned.
    pub join_unknown_channel_result: u8,
    /// Share headers of server data PDUs (Set Error Info).
    pub share: ShareDataHeader,
}

/// GCC Conference Create Response fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GccPersona {
    pub node_id: u16,
    pub tag: u32,
    pub result: u8,
    /// Four-character H.221 key.
    pub h221_key: String,
    /// Declared `connectPDU` length; `None` writes the real length.
    pub connect_pdu_length: Option<u16>,
}

/// `TS_UD_SC_CORE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerCorePersona {
    pub version: u32,
    /// Echo the client's `requestedProtocols`.
    pub echo_requested_protocols: bool,
    /// `earlyCapabilityFlags` (written only when the protocols are echoed).
    pub early_capability_flags: Option<u32>,
}

/// `TS_UD_SC_SEC1`. Both values must be zero: standard RDP security is not implemented.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSecurityPersona {
    pub encryption_method: u32,
    pub encryption_level: u32,
}

/// `TS_UD_SC_NET` and channel numbering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerNetworkPersona {
    /// I/O channel id; static channels follow it.
    pub io_channel_id: u16,
    /// Pad the channel id array to an even count.
    pub pad_odd_channel_count: bool,
    /// Most static channels assigned (further client channels are ignored).
    pub max_static_channels: u16,
}

/// How the MCS user channel is numbered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum UserChannel {
    /// The id after the last static or message channel: `{ mode: after_channels }`.
    AfterChannels,
    /// A constant: `{ mode: fixed, value: 1007 }`.
    Fixed {
        /// The channel id.
        value: u16,
    },
}

/// Licensing after the Client Info PDU.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum LicensingPersona {
    /// A License Error PDU (for example `STATUS_VALID_CLIENT`).
    ErrorAlert(LicenseErrorAlert),
    /// Send nothing.
    Skip,
}

/// How a session ends once credentials are captured (no graphical session is offered).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndingsPersona {
    /// After an accepted credential.
    pub accepted: Ending,
    /// After a rejected or absent credential.
    pub rejected: Ending,
}

/// The last PDUs before the close.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ending {
    /// Set Error Info PDU `errorInfo`.
    pub error_info: Option<u32>,
    /// Disconnect Provider Ultimatum reason.
    pub disconnect_reason: Option<u8>,
}

/// Timeouts, in milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimeoutsPersona {
    /// Waiting for the Connection Request.
    pub connection_request_ms: u64,
    /// TLS handshake.
    pub tls_handshake_ms: u64,
    /// Each CredSSP message.
    pub credssp_message_ms: u64,
    /// Each MCS PDU.
    pub mcs_message_ms: u64,
    /// Whole connection.
    pub session_total_ms: u64,
    /// How long a `hang` violation keeps the connection open.
    pub hang_ms: u64,
    /// Graceful shutdown of the transport.
    pub shutdown_ms: u64,
}

/// Resource limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsPersona {
    /// Largest `TSRequest` accepted, in bytes.
    pub max_credssp_message_len: u32,
    /// Most `TSRequest` messages per connection.
    pub max_credssp_rounds: u32,
    /// Most MCS domain PDUs before the Client Info PDU.
    pub max_mcs_pdus: u32,
}

/// What the server does on a protocol violation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum ViolationAction {
    /// Close the transport.
    Close,
    /// Stop answering; close after [`TimeoutsPersona::hang_ms`] or when the peer closes.
    Hang,
    /// Send an X.224 Disconnect Request, then close.
    X224Disconnect { reason: u8 },
    /// Send an MCS Disconnect Provider Ultimatum, then close.
    McsDisconnect { reason: u8 },
}

/// Categories of protocol violation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViolationKind {
    /// The first bytes are not a TPKT header (TLS hello, HTTP, garbage).
    NotTpkt,
    /// TPKT length shorter than its header.
    BadTpktLength,
    /// Malformed X.224 Connection Request.
    BadConnectionRequest,
    /// Malformed `RDP_NEG_REQ`.
    BadNegotiationRequest,
    /// A TPDU other than the one expected.
    UnexpectedTpdu,
    /// Malformed or unexpected CredSSP message.
    BadCredsspMessage,
    /// Malformed MCS Connect Initial or GCC request.
    BadMcsConnectInitial,
    /// `serverSelectedProtocol` differs from the negotiated protocol.
    SelectedProtocolMismatch,
    /// Malformed MCS domain PDU.
    BadMcsDomainPdu,
    /// Well-formed but unexpected MCS PDU.
    UnexpectedMcsPdu,
    /// Malformed Client Info PDU.
    BadClientInfo,
    /// A configured limit was exceeded.
    LimitExceeded,
}

/// One [`ViolationAction`] per [`ViolationKind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViolationsPersona {
    pub not_tpkt: ViolationAction,
    pub bad_tpkt_length: ViolationAction,
    pub bad_connection_request: ViolationAction,
    pub bad_negotiation_request: ViolationAction,
    pub unexpected_tpdu: ViolationAction,
    pub bad_credssp_message: ViolationAction,
    pub bad_mcs_connect_initial: ViolationAction,
    pub selected_protocol_mismatch: ViolationAction,
    pub bad_mcs_domain_pdu: ViolationAction,
    pub unexpected_mcs_pdu: ViolationAction,
    pub bad_client_info: ViolationAction,
    pub limit_exceeded: ViolationAction,
}

impl ViolationsPersona {
    /// The action for `kind`.
    pub fn action(&self, kind: ViolationKind) -> ViolationAction {
        match kind {
            ViolationKind::NotTpkt => self.not_tpkt,
            ViolationKind::BadTpktLength => self.bad_tpkt_length,
            ViolationKind::BadConnectionRequest => self.bad_connection_request,
            ViolationKind::BadNegotiationRequest => self.bad_negotiation_request,
            ViolationKind::UnexpectedTpdu => self.unexpected_tpdu,
            ViolationKind::BadCredsspMessage => self.bad_credssp_message,
            ViolationKind::BadMcsConnectInitial => self.bad_mcs_connect_initial,
            ViolationKind::SelectedProtocolMismatch => self.selected_protocol_mismatch,
            ViolationKind::BadMcsDomainPdu => self.bad_mcs_domain_pdu,
            ViolationKind::UnexpectedMcsPdu => self.unexpected_mcs_pdu,
            ViolationKind::BadClientInfo => self.bad_client_info,
            ViolationKind::LimitExceeded => self.limit_exceeded,
        }
    }
}

/// A persona the engine cannot run.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("invalid RDP persona: {0}")]
pub struct PersonaError(pub String);

impl RdpPersona {
    /// Whether any outcome selects TLS (and so needs a [`rsh_base::TlsUpgrader`]).
    pub fn may_select_tls(&self) -> bool {
        self.negotiation
            .outcomes()
            .any(|o| matches!(o, SelectionOutcome::Select { .. }))
    }

    /// Whether any outcome selects CredSSP (and so needs a [`rsh_base::TokenExchangeFactory`]).
    pub fn may_select_nla(&self) -> bool {
        self.negotiation
            .outcomes()
            .any(|o| matches!(o, SelectionOutcome::Select { protocol, .. } if protocol.is_nla()))
    }

    /// Checks that the engine can honour every value.
    pub fn validate(&self) -> Result<(), PersonaError> {
        let err = |m: String| Err(PersonaError(m));
        for o in self.negotiation.outcomes() {
            if let SelectionOutcome::Select { protocol, .. } = o
                && !protocol.implemented()
            {
                return err(format!(
                    "selecting {protocol:?} is not implemented; use a failure code instead"
                ));
            }
        }
        let c = &self.credssp;
        if !(2..=6).contains(&c.server_version) {
            return err(format!(
                "credssp.server_version {} not in 2..=6",
                c.server_version
            ));
        }
        if c.min_client_version > c.server_version {
            return err("credssp.min_client_version above server_version".to_owned());
        }
        if !c.accept_raw_ntlm && !c.accept_spnego && self.may_select_nla() {
            return err("credssp accepts no mechanism".to_owned());
        }
        let m = &self.mcs;
        if m.gcc.h221_key.len() != 4 || !m.gcc.h221_key.is_ascii() {
            return err("mcs.gcc.h221_key must be four ASCII characters".to_owned());
        }
        if m.gcc.node_id < 1001 {
            return err("mcs.gcc.node_id below 1001".to_owned());
        }
        if m.security.encryption_method != 0 || m.security.encryption_level != 0 {
            return err(
                "standard RDP security (non-zero encryption method or level) is not implemented"
                    .to_owned(),
            );
        }
        if !m.block_order.contains(&ServerBlock::Core) {
            return err("mcs.block_order must contain core".to_owned());
        }
        for (i, b) in m.block_order.iter().enumerate() {
            if m.block_order.iter().skip(i + 1).any(|x| x == b) {
                return err(format!("mcs.block_order repeats {b:?}"));
            }
        }
        if m.network.io_channel_id < 1001 || m.server_initiator < 1001 {
            return err("mcs channel and user ids start at 1001".to_owned());
        }
        if let UserChannel::Fixed { value: id } = m.user_channel
            && id < 1001
        {
            return err("mcs.user_channel below 1001".to_owned());
        }
        let static_end =
            u32::from(m.network.io_channel_id) + u32::from(m.network.max_static_channels) + 2;
        if static_end > u32::from(u16::MAX) {
            return err("mcs channel numbering overflows".to_owned());
        }
        let t = &self.timeouts;
        if [
            t.connection_request_ms,
            t.tls_handshake_ms,
            t.credssp_message_ms,
            t.mcs_message_ms,
            t.session_total_ms,
            t.shutdown_ms,
        ]
        .contains(&0)
        {
            return err("timeouts must be positive".to_owned());
        }
        let l = &self.limits;
        if l.max_credssp_message_len < 16 || l.max_credssp_rounds == 0 || l.max_mcs_pdus == 0 {
            return err("limits too small".to_owned());
        }
        Ok(())
    }
}
