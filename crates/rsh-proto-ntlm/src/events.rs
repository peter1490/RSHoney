//! Typed telemetry: client fingerprint material, anomalies and verification outcomes.

use rsh_base::ConnInfo;
use serde::{Deserialize, Serialize};

use crate::checks::{ChannelBindingReport, SingleHostReport, TimestampReport};
use crate::flags::NegotiateFlags;
use crate::krb::KerberosToken;
use crate::messages::{Anomaly, AuthenticateMessage, NegotiateMessage};
use crate::negoex::NegoExToken;
use crate::spnego::{NegTokenInit, NegTokenResp};
use crate::verify::{MicStatus, ResponseScheme, VerifyFailure};
use crate::wire::hex_serde;

/// What the honey-account check concluded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum Verification {
    /// Anonymous authentication: nothing to verify.
    Anonymous,
    /// The user is not a honey account (no known password): not verified.
    UnknownAccount,
    /// The response matches the honey account's password.
    Verified { mic: MicStatus },
    /// The response does not verify.
    Failed { reason: VerifyFailure },
}

/// One telemetry event of an NTLM / SPNEGO exchange.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum NtlmEvent {
    /// The client's NEGOTIATE: flags, version, names — client fingerprint material.
    Negotiate {
        message: NegotiateMessage,
        #[serde(with = "hex_serde")]
        raw: Vec<u8>,
    },
    /// The CHALLENGE sent back.
    ChallengeSent {
        flags: NegotiateFlags,
        server_challenge: [u8; 8],
    },
    /// The client's AUTHENTICATE, decoded (responses, names, version, client AV pairs such
    /// as the target SPN and channel bindings, MIC presence).
    Authenticate {
        message: Box<AuthenticateMessage>,
        scheme: ResponseScheme,
    },
    /// The client's SPNEGO NegTokenInit: offered mechanisms and optimistic token.
    SpnegoInit {
        token: NegTokenInit,
        #[serde(with = "hex_serde")]
        raw: Vec<u8>,
    },
    /// A client NegTokenResp (structure only).
    SpnegoResp { token: NegTokenResp },
    /// Result of the honey-account check.
    Verification { verification: Verification },
    /// Something irregular in the client's tokens or their sequence.
    Anomaly { anomaly: Anomaly },
    /// The NTLMv2 client timestamp compared with the decoy's clock.
    ClientTimestamp { report: TimestampReport },
    /// The client's channel bindings compared with the channel's.
    ChannelBinding { report: ChannelBindingReport },
    /// The client's `MsvAvSingleHost`: its `MachineID` identifies the client machine for
    /// one boot.
    SingleHost { report: SingleHostReport },
    /// A connectionless exchange began with a server-initiated CHALLENGE.
    ConnectionlessChallenge {
        flags: NegotiateFlags,
        server_challenge: [u8; 8],
    },
    /// A Kerberos token the acceptor recognised (and did not accept): realm, service name
    /// and encryption types of the presented ticket.
    KerberosToken {
        token: KerberosToken,
        #[serde(with = "hex_serde")]
        raw: Vec<u8>,
    },
    /// A NegoEx token the acceptor recognised (and did not accept): the authentication
    /// schemes and messages the client sent.
    NegoEx {
        token: NegoExToken,
        #[serde(with = "hex_serde")]
        raw: Vec<u8>,
    },
}

/// Receives the events of exchanges started by [`crate::NtlmFactory`].
pub trait NtlmObserver: Send + Sync + 'static {
    /// Called synchronously from `TokenExchange::step`; keep it cheap.
    fn on_event(&self, conn: &ConnInfo, service: &str, event: &NtlmEvent);
}
