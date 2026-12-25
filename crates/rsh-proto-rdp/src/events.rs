//! Telemetry emitted by the engine, the handler trait that receives it and supplies the shared
//! building blocks, and the per-connection summary.

use std::sync::Arc;

use rsh_base::{
    AuthDecision, AuthPolicy, CapturedCredential, ConnInfo, Mechanism, RejectAll, TlsSummary,
    TlsUpgrader, TokenExchangeFactory,
};
use serde::{Deserialize, Serialize};

use crate::codec::activation::{ClientDataPdu, ConfirmActive};
use crate::codec::gcc::ClientData;
use crate::codec::mcs::ConnectInitial;
use crate::codec::rdp::{ClientInfo, SecurityExchange};
use crate::codec::rdstls::RdstlsRequestSummary;
use crate::codec::x224::ConnectionRequest;
use crate::persona::{SecurityProtocol, ViolationKind};
use crate::reconnect::{ReconnectOutcome, ReconnectStore};
use crate::sealing::{NtlmSealOptions, NtlmSessionSecurity, Role, SessionSecurity};

/// Connection phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    ConnectionRequest,
    Tls,
    Credssp,
    EarlyUserAuthorization,
    McsConnect,
    McsDomain,
    Licensing,
    Finished,
    /// RDSTLS authentication inside TLS.
    Rdstls,
    /// Capability exchange and connection finalisation.
    Activation,
}

/// What the server answered to the Connection Request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum NegotiationResult {
    /// `RDP_NEG_RSP`.
    Selected {
        protocol: SecurityProtocol,
        flags: u8,
    },
    /// `RDP_NEG_FAILURE`.
    Failed { code: u32 },
    /// Closed without answering.
    Refused,
}

/// Where a credential came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialSource {
    /// The `mstshash` cookie of the Connection Request (user-name hint, no secret).
    CookieHint,
    /// The NTLM / SPNEGO exchange inside CredSSP (challenge–response).
    NlaTokenExchange,
    /// Decrypted CredSSP `TSCredentials` (clear text).
    CredsspTsCredentials,
    /// The Client Info PDU.
    ClientInfo,
    /// Keystrokes a connected client sent, ended by `ENTER`: what it typed at the login
    /// window (reassembled with the US layout; no decision is made on it).
    LoginWindow,
    /// The RDSTLS Authentication Request (redirection credentials).
    Rdstls,
}

/// Variant of the CredSSP public-key binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingScheme {
    /// Versions 2–4: the encrypted `SubjectPublicKey` itself.
    LegacyPublicKey,
    /// Versions 5–6: SHA-256 over magic, client nonce and `SubjectPublicKey`.
    NonceHash,
}

/// Why the connection ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DisconnectReason {
    /// The peer closed the transport.
    PeerClosed,
    /// A per-message or whole-connection timeout fired.
    Timeout,
    /// A protocol violation; the persona's action was taken.
    ProtocolViolation { violation: ViolationKind },
    /// `RDP_NEG_FAILURE` was sent.
    NegotiationFailed { code: u32 },
    /// The persona closes without answering this request.
    Refused,
    /// The TLS upgrade failed.
    TlsFailed,
    /// Authentication failed (rejected account, failed exchange, bad binding or credentials).
    AuthenticationFailed,
    /// Authenticated but not authorised (Early User Authorization Result).
    AuthorizationDenied,
    /// The client reported a CredSSP error code.
    ClientAborted { code: u32 },
    /// The client sent a Disconnect Provider Ultimatum.
    ClientDisconnected { reason: u8 },
    /// Credentials were captured and the persona's ending was played.
    SessionEnded,
    /// Transport error.
    Io { error: String },
}

/// One telemetry event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum RdpEvent {
    /// A reply could not be written, or the transport failed: what follows is read and not
    /// answered, and the passwords in it are not put to the policy.
    Unanswered {
        /// Where the session was.
        stage: Stage,
        /// The transport error.
        error: String,
    },
    /// The X.224 Connection Request, raw and parsed.
    ConnectionRequest {
        raw: Vec<u8>,
        request: ConnectionRequest,
    },
    /// The server's answer to it.
    Negotiation {
        requested_protocols: Option<u32>,
        result: NegotiationResult,
    },
    /// TLS is up; the TLS layer holds the client hello for fingerprinting.
    TlsEstablished { tls: TlsSummary },
    /// The TLS upgrade failed.
    TlsFailed { error: String },
    /// First CredSSP message: version and first security token (fingerprint material).
    CredsspStart {
        client_version: u32,
        mechanism: Mechanism,
        token: Vec<u8>,
        raw: Vec<u8>,
    },
    /// Outcome of the public-key binding check. `verified: None` when the server key is unknown.
    PublicKeyBinding {
        scheme: BindingScheme,
        effective_version: u32,
        verified: Option<bool>,
    },
    /// Early User Authorization Result sent.
    EarlyUserAuthorization { result: u32 },
    /// MCS Connect Initial with its client data blocks (client name, build, keyboard layout…).
    ClientData {
        connect_initial: Box<ConnectInitial>,
        h221_key: String,
        data: Box<ClientData>,
    },
    /// Client Info PDU (password removed; it is in the credential event).
    ClientInfo { info: Box<ClientInfo> },
    /// An authentication attempt.
    Credential {
        source: CredentialSource,
        credential: CapturedCredential,
        decision: Option<AuthDecision>,
    },
    /// Something a real client would not do, or a recoverable oddity.
    Anomaly {
        stage: Stage,
        kind: String,
        detail: String,
        excerpt: Vec<u8>,
    },
    /// The connection ended.
    Disconnect {
        stage: Stage,
        reason: DisconnectReason,
    },
}

/// Telemetry of the standard-security, RDSTLS and activation paths, delivered through
/// [`RdpHandler::on_extension_event`] (interleaved in order with [`RdpEvent`]s).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum RdpExtensionEvent {
    /// A fresh auto-reconnect cookie was handed to the client.
    AutoReconnectCookieIssued { logon_id: u32 },
    /// The client presented an auto-reconnect cookie (Client Info or RDSTLS).
    AutoReconnectChecked {
        logon_id: Option<u32>,
        outcome: ReconnectOutcome,
        /// Whose session a valid cookie gives back.
        principal: Option<String>,
    },
    /// Standard RDP security chosen in the MCS Connect Response.
    StandardSecuritySelected {
        /// The client's `encryptionMethods` and `extEncryptionMethods`.
        client_methods: u32,
        client_ext_methods: u32,
        encryption_method: u32,
        encryption_level: u32,
        server_random: Vec<u8>,
    },
    /// The client's Security Exchange PDU and the client random it decrypted to.
    SecurityExchange {
        flags: u16,
        exchange: SecurityExchange,
        client_random: Vec<u8>,
    },
    /// A protected client PDU whose MAC did not verify.
    MacMismatch { flags: u16, length: usize },
    /// The RDSTLS Capabilities PDU was sent.
    RdstlsCapabilities {
        version: u16,
        supported_versions: u16,
    },
    /// The client's RDSTLS Authentication Request (the password blob itself is in the
    /// credential event).
    RdstlsAuthRequest { request: RdstlsRequestSummary },
    /// The RDSTLS Authentication Response sent.
    RdstlsAuthResponse { result_code: u32 },
    /// The Demand Active PDU was sent.
    DemandActiveSent {
        share_id: u32,
        capability_sets: usize,
    },
    /// The client's Confirm Active PDU (capability sets: fingerprint material).
    ConfirmActive { confirm: Box<ConfirmActive> },
    /// A client Share Data PDU during the finalisation.
    ActivationPdu { pdu: ClientDataPdu },
    /// A fast-path PDU during the finalisation (not decoded).
    FastPathPdu { header: u8, length: usize },
    /// The finalisation reached the persona's last client PDU.
    ActivationComplete { client_pdus: u32 },
}

/// Receives events and supplies the shared building blocks. Implemented by the farm.
pub trait RdpHandler: Send + Sync + 'static {
    /// Receives every event, in order. Must not block.
    fn on_event(&self, conn: &ConnInfo, event: RdpEvent);

    /// Receives the events of the standard-security, RDSTLS and activation paths. Must not
    /// block. The default drops them.
    fn on_extension_event(&self, _conn: &ConnInfo, _event: RdpExtensionEvent) {}

    /// In-band TLS upgrade. Required if the persona may select TLS or CredSSP.
    fn tls_upgrader(&self) -> Option<Arc<dyn TlsUpgrader>> {
        None
    }

    /// NTLM / SPNEGO exchanges. Required if the persona may select CredSSP.
    fn token_exchange(&self) -> Option<Arc<dyn TokenExchangeFactory>> {
        None
    }

    /// Auto-reconnect cookies kept between connections. Without a store (the default) none is
    /// issued and none accepted.
    fn reconnect_store(&self) -> Option<Arc<dyn ReconnectStore>> {
        None
    }

    /// Verdict on Client Info credentials (non-NLA path).
    fn auth_policy(&self) -> Arc<dyn AuthPolicy> {
        Arc::new(RejectAll)
    }

    /// The DER `SubjectPublicKey` (contents of the BIT STRING, without the unused-bits byte) of
    /// the certificate the TLS upgrader presented on this connection. Needed for CredSSP
    /// version 5+ and to detect interception on earlier versions.
    fn server_public_key(&self, _conn: &ConnInfo) -> Option<Vec<u8>> {
        None
    }

    /// Session security keyed by the exchange's session key. The default implements NTLM
    /// extended session security with 128-bit keys and key exchange, which is what CredSSP
    /// clients negotiate; Kerberos is not supported.
    fn session_security(
        &self,
        mechanism: &Mechanism,
        session_key: &[u8],
    ) -> Option<Box<dyn SessionSecurity>> {
        match mechanism {
            Mechanism::Ntlm | Mechanism::Spnego => Some(Box::new(NtlmSessionSecurity::new(
                session_key,
                Role::Server,
                NtlmSealOptions::CREDSSP,
            ))),
            Mechanism::Other(_) => None,
        }
    }
}

/// Outcome of one connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpSummary {
    /// Last stage reached.
    pub stage: Stage,
    pub disconnect: DisconnectReason,
    /// `mstshash` cookie.
    pub cookie: Option<String>,
    pub requested_protocols: Option<u32>,
    pub negotiation: Option<NegotiationResult>,
    pub tls: Option<TlsSummary>,
    pub credssp_client_version: Option<u32>,
    /// Credential events emitted (cookie hints included).
    pub credentials_captured: u32,
    /// Honey account the client authenticated as.
    pub authenticated_principal: Option<String>,
    pub client_name: Option<String>,
    pub client_build: Option<u32>,
    pub anomalies: u32,
    /// Duration measured with [`rsh_base::Env::monotonic`].
    pub duration_ms: u64,
    /// Standard RDP security method selected (`None` under enhanced security).
    #[serde(default)]
    pub encryption_method: Option<u32>,
    /// The capability exchange and finalisation completed.
    #[serde(default)]
    pub activated: bool,
}
