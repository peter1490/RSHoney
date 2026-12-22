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
    /// Standard RDP security (RSA key exchange, RC4 encryption and MAC), used when a rule
    /// selects `rdp`. Required in that case.
    #[serde(default)]
    pub standard_security: Option<StandardSecurityPersona>,
    /// RDSTLS, used when a rule selects `rdstls`. Required in that case.
    #[serde(default)]
    pub rdstls: Option<RdstlsPersona>,
    /// Capability exchange and connection finalisation after licensing. `None`: the
    /// persona's ending follows licensing directly.
    #[serde(default)]
    pub activation: Option<ActivationPersona>,
}

/// Byte strings written as hexadecimal text in persona documents.
pub mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    /// Serialises bytes as lower-case hexadecimal.
    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(bytes))
    }

    /// Parses hexadecimal, ignoring ASCII whitespace and `:` separators.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        let digits: String = text
            .chars()
            .filter(|c| !c.is_ascii_whitespace() && *c != ':')
            .collect();
        hex::decode(digits).map_err(serde::de::Error::custom)
    }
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
    /// `PROTOCOL_RDP` (value 0): standard RDP security, RSA key exchange and RC4. Selecting
    /// it needs [`RdpPersona::standard_security`]. Not part of [`Self::ALL`], which lists the
    /// protocols that have a bit.
    Rdp,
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

    /// The protocol's bit in `requestedProtocols` / `selectedProtocol` (0 for `rdp`).
    pub const fn bit(self) -> u32 {
        match self {
            Self::Rdp => 0x00,
            Self::Ssl => 0x01,
            Self::Hybrid => 0x02,
            Self::Rdstls => 0x04,
            Self::HybridEx => 0x08,
            Self::Rdsaad => 0x10,
        }
    }

    /// Whether this engine can carry the protocol after selecting it.
    pub const fn implemented(self) -> bool {
        matches!(
            self,
            Self::Rdp | Self::Ssl | Self::Hybrid | Self::HybridEx | Self::Rdstls
        )
    }

    /// Whether the protocol runs over TLS.
    pub const fn needs_tls(self) -> bool {
        matches!(
            self,
            Self::Ssl | Self::Hybrid | Self::HybridEx | Self::Rdstls | Self::Rdsaad
        )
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

/// `TS_UD_SC_SEC1` under enhanced security (TLS, CredSSP, RDSTLS). Both values must be zero;
/// standard RDP security has its own section, [`StandardSecurityPersona`].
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
    /// Largest field of an RDSTLS Authentication Request, in bytes.
    #[serde(default = "default_max_rdstls_field_len")]
    pub max_rdstls_field_len: u16,
    /// Milliseconds spent reading what a client that can no longer be answered had sent.
    /// Zero reads nothing more.
    #[serde(default = "default_close_grace_ms")]
    pub close_grace_ms: u64,
    /// Bytes read then, at most.
    #[serde(default = "default_close_grace_bytes")]
    pub close_grace_bytes: u64,
}

fn default_close_grace_ms() -> u64 {
    2_000
}

fn default_close_grace_bytes() -> u64 {
    256 * 1024
}

fn default_max_rdstls_field_len() -> u16 {
    4096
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
    /// The client supports none of the persona's standard-security encryption methods.
    NoCommonEncryptionMethod,
    /// Malformed Security Exchange PDU, or a client random that does not decrypt.
    BadSecurityExchange,
    /// An encrypted PDU whose MAC does not verify, or a PDU that cannot be decrypted.
    BadEncryptedPdu,
    /// Malformed or unexpected RDSTLS PDU.
    BadRdstlsMessage,
    /// Malformed or unexpected PDU during capability exchange and finalisation.
    BadActivationPdu,
}

fn close_action() -> ViolationAction {
    ViolationAction::Close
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
    #[serde(default = "close_action")]
    pub no_common_encryption_method: ViolationAction,
    #[serde(default = "close_action")]
    pub bad_security_exchange: ViolationAction,
    #[serde(default = "close_action")]
    pub bad_encrypted_pdu: ViolationAction,
    #[serde(default = "close_action")]
    pub bad_rdstls_message: ViolationAction,
    #[serde(default = "close_action")]
    pub bad_activation_pdu: ViolationAction,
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
            ViolationKind::NoCommonEncryptionMethod => self.no_common_encryption_method,
            ViolationKind::BadSecurityExchange => self.bad_security_exchange,
            ViolationKind::BadEncryptedPdu => self.bad_encrypted_pdu,
            ViolationKind::BadRdstlsMessage => self.bad_rdstls_message,
            ViolationKind::BadActivationPdu => self.bad_activation_pdu,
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
            .any(|o| matches!(o, SelectionOutcome::Select { protocol, .. } if protocol.needs_tls()))
    }

    /// Whether any outcome selects `protocol`.
    pub fn may_select(&self, protocol: SecurityProtocol) -> bool {
        self.negotiation
            .outcomes()
            .any(|o| matches!(o, SelectionOutcome::Select { protocol: p, .. } if *p == protocol))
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
        if l.close_grace_ms > 60_000 || l.close_grace_bytes > 1 << 24 {
            return err("close grace too large".to_owned());
        }
        if self.may_select(SecurityProtocol::Rdp) && !m.block_order.contains(&ServerBlock::Security)
        {
            return err("selecting rdp requires a security block in mcs.block_order".to_owned());
        }
        match &self.standard_security {
            Some(ss) => ss.validate()?,
            None if self.may_select(SecurityProtocol::Rdp) => {
                return err("selecting rdp requires standard_security".to_owned());
            }
            None => {}
        }
        if self.rdstls.is_none() && self.may_select(SecurityProtocol::Rdstls) {
            return err("selecting rdstls requires rdstls".to_owned());
        }
        if let Some(a) = &self.activation {
            a.validate()?;
        }
        Ok(())
    }
}

/// `ENCRYPTION_METHOD_40BIT`.
pub const ENCRYPTION_METHOD_40BIT: u32 = 0x0000_0001;
/// `ENCRYPTION_METHOD_128BIT`.
pub const ENCRYPTION_METHOD_128BIT: u32 = 0x0000_0002;
/// `ENCRYPTION_METHOD_56BIT`.
pub const ENCRYPTION_METHOD_56BIT: u32 = 0x0000_0008;
/// `ENCRYPTION_METHOD_FIPS` (Triple DES, only at `encryptionLevel` 4).
pub const ENCRYPTION_METHOD_FIPS: u32 = 0x0000_0010;

/// Standard RDP security ([MS-RDPBCGR] 5.3): what `TS_UD_SC_SEC1` carries and how the server
/// protects its PDUs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StandardSecurityPersona {
    /// Encryption methods the server accepts, most preferred first: `0x01` (40-bit), `0x02`
    /// (128-bit), `0x08` (56-bit), `0x10` (FIPS). The first one the client offers is
    /// selected.
    pub method_preference: Vec<u32>,
    /// `encryptionLevel`: 1 (low: client-to-server only), 2 (client compatible), 3 (high) or
    /// 4 (FIPS, whose only method is `0x10`). 0 (none) selects no method and sends no random
    /// or certificate.
    pub encryption_level: u32,
    /// When the client's `encryptionMethods` is zero, read `extEncryptionMethods` instead
    /// (the French-locale clients of [MS-RDPBCGR] 2.2.1.3.3).
    #[serde(default)]
    pub use_ext_encryption_methods: bool,
    /// `serverCertificate` exactly as sent: a proprietary certificate (`dwVersion` 1) or an
    /// X.509 chain (`dwVersion` 2). Built offline; the engine never signs anything.
    #[serde(with = "hex_bytes")]
    pub server_certificate: Vec<u8>,
    /// The RSA private key matching the certificate's public key, used to decrypt the
    /// client random.
    pub private_key: RsaPrivateKeyPersona,
    /// Server PDUs use the salted MAC (`SEC_SECURE_CHECKSUM`).
    #[serde(default)]
    pub secure_checksum: bool,
    /// At level 1, server-to-client PDUs are not encrypted: the flags of the basic security
    /// header they carry, or `None` for no header.
    #[serde(default)]
    pub low_level_server_header: Option<u16>,
    /// When the License Error PDU is encrypted (its security flags gain `SEC_ENCRYPT`) at
    /// levels 2 and 3.
    #[serde(default)]
    pub license_encryption: LicenseEncryption,
}

/// When the server encrypts its licensing PDU under standard security.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenseEncryption {
    /// Never (the licensing PDU keeps the persona's flags).
    #[default]
    Never,
    /// Always.
    Always,
    /// When the client set `SEC_LICENSE_ENCRYPT_CS` in its Security Exchange or Client Info
    /// PDU.
    WhenClientRequests,
}

/// An RSA private key: big-endian modulus and private exponent.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RsaPrivateKeyPersona {
    #[serde(with = "hex_bytes")]
    pub modulus: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub private_exponent: Vec<u8>,
}

impl std::fmt::Debug for RsaPrivateKeyPersona {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RsaPrivateKeyPersona")
            .field("modulus_bytes", &self.modulus.len())
            .finish_non_exhaustive()
    }
}

/// Largest RSA modulus accepted, in bytes (4096 bits).
pub const MAX_RSA_MODULUS_LEN: usize = 512;
/// Largest server certificate accepted, in bytes.
pub const MAX_SERVER_CERTIFICATE_LEN: usize = 16 * 1024;

impl StandardSecurityPersona {
    /// Checks that the engine can honour every value.
    pub fn validate(&self) -> Result<(), PersonaError> {
        let err = |m: &str| Err(PersonaError(format!("standard_security: {m}")));
        if self.encryption_level > 4 {
            return err("encryption_level must be 0..=4");
        }
        if self.encryption_level > 0 {
            if self.method_preference.is_empty() {
                return err("method_preference is empty");
            }
            let allowed: &[u32] = if self.encryption_level == 4 {
                &[ENCRYPTION_METHOD_FIPS]
            } else {
                &[
                    ENCRYPTION_METHOD_40BIT,
                    ENCRYPTION_METHOD_56BIT,
                    ENCRYPTION_METHOD_128BIT,
                ]
            };
            if self.method_preference.iter().any(|m| !allowed.contains(m)) {
                return err(
                    "method_preference: 0x10 goes with encryption_level 4, 0x01, 0x02 and \
                     0x08 with levels 1 to 3",
                );
            }
        }
        if self.server_certificate.is_empty()
            || self.server_certificate.len() > MAX_SERVER_CERTIFICATE_LEN
        {
            return err("server_certificate must hold 1 to 16384 bytes");
        }
        let k = &self.private_key;
        let modulus = k.modulus.iter().skip_while(|b| **b == 0).count();
        if !(32..=MAX_RSA_MODULUS_LEN).contains(&modulus) {
            return err("private_key.modulus must be 256 to 4096 bits");
        }
        if k.private_exponent.iter().all(|b| *b == 0) || k.private_exponent.len() > k.modulus.len()
        {
            return err("private_key.private_exponent is zero or longer than the modulus");
        }
        if let Ok(cert) = crate::stdsec::parse_proprietary_certificate(&self.server_certificate)
            && crate::stdsec::trim_be(&cert.modulus_be) != crate::stdsec::trim_be(&k.modulus)
        {
            return err("the proprietary certificate's modulus differs from private_key.modulus");
        }
        Ok(())
    }
}

/// RDSTLS ([MS-RDPBCGR] 5.4.5.3): the capabilities the server announces and its answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RdstlsPersona {
    /// `Version` of the server's RDSTLS PDUs.
    pub version: u16,
    /// `SupportedVersions` of the Capabilities PDU.
    pub supported_versions: u16,
    /// `ResultCode` when the policy accepts the credential.
    pub accepted_result: u32,
    /// `ResultCode` when the policy rejects it.
    pub rejected_result: u32,
    /// Close after a rejection (otherwise the connection continues to MCS like Windows
    /// does with a logon screen).
    pub close_after_rejection: bool,
}

/// Capability exchange and connection finalisation ([MS-RDPBCGR] 1.3.1.1 phases 9–10),
/// without a graphical session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivationPersona {
    /// Run the activation only after an accepted credential (otherwise always).
    #[serde(default)]
    pub only_when_accepted: bool,
    /// `shareId` of the Demand Active PDU.
    pub share_id: u32,
    /// `pduSource` of the Demand Active PDU.
    pub pdu_source: u16,
    /// `sourceDescriptor` bytes.
    #[serde(with = "hex_bytes")]
    pub source_descriptor: Vec<u8>,
    /// `pad2Octets` of the Demand Active PDU.
    #[serde(default)]
    pub pad2_octets: u16,
    /// Capability sets in emission order.
    pub capability_sets: Vec<CapabilitySetPersona>,
    /// `sessionId` of the Demand Active PDU.
    pub session_id: u32,
    /// Server PDUs of the finalisation, each sent after the client PDU it names.
    pub finalisation: Vec<FinalisationStep>,
    /// The client PDU that completes the activation; the ending follows.
    pub complete_after: ClientActivationPdu,
    /// Most client PDUs accepted during the activation.
    pub max_client_pdus: u32,
}

impl ActivationPersona {
    fn validate(&self) -> Result<(), PersonaError> {
        let err = |m: &str| Err(PersonaError(format!("activation: {m}")));
        if self.max_client_pdus == 0 {
            return err("max_client_pdus must be positive");
        }
        if self.source_descriptor.len() > 256 || self.capability_sets.len() > 64 {
            return err("too many capability sets or source descriptor too long");
        }
        let total: usize = self
            .capability_sets
            .iter()
            .map(|c| c.data.len().saturating_add(4))
            .sum();
        if total > 32 * 1024 || self.capability_sets.iter().any(|c| c.data.len() > 0xFFFB) {
            return err("capability sets too large");
        }
        for step in &self.finalisation {
            if let ServerActivationPdu::Raw { payload, .. } = &step.send
                && payload.len() > 8 * 1024
            {
                return err("raw finalisation payload too large");
            }
        }
        Ok(())
    }
}

/// One server capability set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilitySetPersona {
    /// `capabilitySetType`.
    pub capability_type: u16,
    /// The capability data after the four-byte header.
    #[serde(with = "hex_bytes")]
    pub data: Vec<u8>,
}

/// A client PDU of the activation, used as a trigger.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientActivationPdu {
    ConfirmActive,
    Synchronize,
    ControlCooperate,
    ControlRequestControl,
    PersistentKeyList,
    FontList,
}

/// A server PDU sent after a client PDU.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinalisationStep {
    pub after: ClientActivationPdu,
    pub send: ServerActivationPdu,
}

/// Where a channel or user id written in a finalisation PDU comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum IdSource {
    /// A constant.
    Fixed { value: u32 },
    /// The client's MCS user channel.
    UserChannel,
    /// [`McsPersona::server_initiator`].
    ServerInitiator,
    /// The I/O channel.
    IoChannel,
}

/// A server data PDU of the finalisation, carried in a Share Data PDU with the
/// [`McsPersona::share`] header.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "pdu", rename_all = "snake_case", deny_unknown_fields)]
pub enum ServerActivationPdu {
    /// Synchronize PDU (`PDUTYPE2_SYNCHRONIZE`).
    Synchronize {
        message_type: u16,
        target_user: IdSource,
    },
    /// Control PDU (`PDUTYPE2_CONTROL`).
    Control {
        action: u16,
        grant_id: IdSource,
        control_id: IdSource,
    },
    /// Save Session Info PDU with a fresh auto-reconnect cookie ([MS-RDPBCGR] 5.5). Sent only
    /// to an accepted session, and only when the handler has a
    /// [`crate::reconnect::ReconnectStore`].
    AutoReconnectCookie {
        /// Session number of the first principal given a cookie.
        first_logon_id: u32,
    },
    /// Font Map PDU (`PDUTYPE2_FONTMAP`).
    FontMap {
        number_entries: u16,
        total_num_entries: u16,
        map_flags: u16,
        entry_size: u16,
    },
    /// Any other data PDU, verbatim (for example a Save Session Info PDU).
    Raw {
        pdu_type2: u8,
        #[serde(with = "hex_bytes")]
        payload: Vec<u8>,
    },
}
