//! Error types.

use thiserror::Error;

/// Failure to decode, encode or process an NTLM or SPNEGO token.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum NtlmError {
    /// The token does not start with `NTLMSSP\0`.
    #[error("not an NTLMSSP message")]
    BadSignature,
    /// The NTLMSSP message type is not the expected one.
    #[error("unexpected NTLMSSP message type {got} (expected {expected})")]
    WrongMessageType { expected: u32, got: u32 },
    /// The token ends before a mandatory field.
    #[error("truncated token: {0}")]
    Truncated(&'static str),
    /// The token is larger than the configured limit.
    #[error("token of {len} bytes exceeds the limit of {limit}")]
    TooLarge { len: usize, limit: usize },
    /// The token does not fit the current state of the exchange.
    #[error("out of sequence: {0}")]
    OutOfSequence(String),
    /// The persona's [`crate::Strictness`] turns the message away.
    #[error("message refused: {0}")]
    Refused(&'static str),
    /// The exchange already finished.
    #[error("exchange already finished")]
    Finished,
    /// The exchange exceeded its configured number of legs.
    #[error("too many legs")]
    TooManyLegs,
    /// Malformed SPNEGO / DER.
    #[error("malformed SPNEGO token: {0}")]
    Spnego(String),
    /// The client offered no acceptable mechanism.
    #[error("no acceptable mechanism offered")]
    NoAcceptableMechanism,
    /// The mechanism is not implemented by this crate.
    #[error("unsupported mechanism: {0}")]
    UnsupportedMechanism(String),
    /// A value could not be encoded (persona value too long...).
    #[error("cannot encode: {0}")]
    Encode(String),
}

/// A persona that cannot be used as is.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("invalid NTLM persona: {0}")]
pub struct PersonaError(pub String);
