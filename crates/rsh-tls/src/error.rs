//! Errors returned by [`crate::accept`].

use serde::Serialize;

use crate::codes::{AlertDescription, ExtensionType};
use crate::hello::{ClientHelloInfo, HelloError};
use crate::hexser;

/// What went wrong during a handshake.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TlsErrorKind {
    /// Transport error.
    Io {
        /// Operating-system error text.
        message: String,
    },
    /// The client closed the connection before the handshake completed.
    PeerClosed,
    /// The handshake did not complete in time.
    Timeout,
    /// The first bytes were not a TLS record.
    NotTls,
    /// An SSL 2.0-compatible ClientHello.
    Sslv2Hello,
    /// The ClientHello did not parse.
    MalformedHello {
        /// What was wrong.
        reason: HelloError,
    },
    /// A record or handshake framing problem, or a limit was exceeded.
    BadRecord {
        /// What was wrong.
        reason: String,
    },
    /// A message that is not valid at this point of the handshake.
    UnexpectedMessage {
        /// Record content type.
        content_type: u8,
        /// Handshake message type, for handshake records.
        handshake_type: Option<u8>,
    },
    /// No protocol version in common.
    UnsupportedVersion,
    /// No cipher suite in common (or none usable with the identity).
    NoCommonCipher,
    /// No key-exchange group in common.
    NoCommonGroup,
    /// No signature scheme in common for the certificate key.
    NoCommonSignature,
    /// The client did not offer null compression.
    NoNullCompression,
    /// `TLS_FALLBACK_SCSV` from a client that supports a higher version.
    InappropriateFallback,
    /// A mandatory TLS 1.3 extension is absent.
    MissingExtension {
        /// The missing extension.
        ext_type: ExtensionType,
    },
    /// The client's SNI matched no identity and the persona refuses unknown names.
    UnknownSni {
        /// The name the client asked for.
        name: String,
    },
    /// ALPN offered, no overlap, and the persona refuses.
    NoAlpnOverlap,
    /// A protected record failed authentication.
    BadRecordMac,
    /// Bad ClientKeyExchange (wrong length, invalid point).
    BadKeyExchange,
    /// The client's Finished did not verify.
    BadFinished,
    /// A `pre_shared_key` extension that is malformed or not last.
    BadPreSharedKey,
    /// The binder of one of our tickets did not verify.
    BadPskBinder,
    /// A renegotiation ClientHello with a missing or wrong RFC 5746 binding.
    RenegotiationInfoMismatch,
    /// Resumption of an extended-master-secret session without the extension (RFC 7627).
    EmsMismatch,
    /// The client sent an alert.
    PeerAlert {
        /// 1 = warning, 2 = fatal.
        level: u8,
        /// Alert description.
        description: AlertDescription,
    },
    /// The persona selected something the engine does not implement.
    Unimplemented {
        /// What was not implemented.
        what: String,
    },
    /// The persona failed validation.
    InvalidPersona {
        /// Validation messages.
        problems: Vec<String>,
    },
    /// Identity or encoding problem on our side.
    Internal {
        /// What went wrong.
        message: String,
    },
}

impl std::fmt::Display for TlsErrorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TlsErrorKind::Io { message } => write!(f, "I/O error: {message}"),
            TlsErrorKind::PeerAlert { level, description } => {
                write!(f, "peer sent alert {description} (level {level})")
            }
            TlsErrorKind::MalformedHello { reason } => write!(f, "malformed ClientHello: {reason}"),
            other => write!(f, "{other:?}"),
        }
    }
}

/// A failed handshake, with everything the client sent so far.
#[derive(Clone, Debug, Serialize)]
pub struct TlsError {
    /// What happened.
    pub kind: TlsErrorKind,
    /// Raw bytes received from the client (up to `limits.max_captured_bytes`).
    #[serde(with = "hexser::bytes")]
    pub client_bytes: Vec<u8>,
    /// The ClientHello, if one was parsed.
    pub client_hello: Option<Box<ClientHelloInfo>>,
    /// The ClientHello handshake message as received, if one was reassembled.
    #[serde(with = "hexser::opt_bytes")]
    pub client_hello_raw: Option<Vec<u8>>,
    /// The alert we sent in reaction, if any: (level, description).
    pub alert_sent: Option<(u8, AlertDescription)>,
}

impl std::fmt::Display for TlsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TLS handshake failed: {}", self.kind)
    }
}

impl std::error::Error for TlsError {}
