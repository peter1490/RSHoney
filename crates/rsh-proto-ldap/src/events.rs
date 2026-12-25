//! Telemetry: typed, serialisable events, the connection summary, and the caller-supplied
//! [`LdapHandler`] that provides the directory, authentication policy, token exchanges, TLS
//! upgrader, write overlay and enumeration-shape table.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use rsh_base::{
    AuthDecision, AuthPolicy, CapturedCredential, ConnInfo, MessageProtection, TlsSummary,
    TlsUpgrader, TokenExchangeFactory,
};
use serde::{Deserialize, Serialize};

use crate::ber::Deviation;
use crate::binding::ChannelBinding;
use crate::filter::Filter;
use crate::msg::{Control, PartialAttribute};
use crate::octets::Octets;
use crate::overlay::WriteOverlay;
use crate::persona::{Outcome, PipelinedAction};
use crate::shapes::EnumerationShapes;
use crate::store::DirectoryStore;

/// Identity class of the requester, for access rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityClass {
    Anonymous,
    Authenticated,
    Privileged,
}

/// Category of a malformed or unusual input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    /// Declared message size above the limit.
    Oversized,
    /// Framing lost: bytes that are not a BER element.
    Unframeable,
    /// Envelope or message ID does not decode.
    BadEnvelope,
    /// Operation body does not decode.
    BadOperation,
    /// A decode limit was reached (filter complexity, attribute counts…).
    LimitExceeded,
    /// A tolerated BER deviation (see `deviations`).
    BerDeviation,
    /// An operation tag this server does not implement.
    UnknownOperation,
    /// The client sent a response-type operation.
    ResponseFromClient,
    /// A control this persona does not recognise.
    UnknownControl,
    /// Non-UTF-8 bytes in a string field.
    InvalidUtf8,
    /// A security token rejected by the exchange.
    AuthTokenMalformed,
    /// Traffic wrapped by a SASL security layer.
    SaslWrappedTraffic,
    /// Operation other than bind during a multi-leg bind.
    BindInterrupted,
    /// Bytes sent after a StartTLS request, before the handshake.
    StartTlsPipelined,
    /// A search exhausted its work budget.
    WorkExhausted,
    /// Anything else.
    Other,
}

/// What a bind attempt looked like and how it ended.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BindEvent {
    pub message_id: i64,
    pub version: i64,
    pub name: Octets,
    /// `simple`, `sasl` or `other`.
    pub method: String,
    /// SASL mechanism or vendor tag.
    pub mechanism: Option<String>,
    /// Leg number of a multi-leg exchange (1-based).
    pub leg: u32,
    /// The credential, once one was captured.
    pub credential: Option<CapturedCredential>,
    pub decision: Option<AuthDecision>,
    pub outcome: Outcome,
    pub result_code: i64,
    /// Principal now bound, on success.
    pub principal: Option<String>,
    /// DN of the directory entry the name resolved to.
    pub entry_dn: Option<String>,
    pub tls: bool,
    /// What this request's token says about channel binding, when it says anything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_binding: Option<ChannelBinding>,
    /// The security layer this bind negotiated: what follows is signed or sealed.
    #[serde(default)]
    pub layer: Option<MessageProtection>,
}

/// Facts about one search: enough to tell what the client learnt.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SearchEvent {
    pub message_id: i64,
    pub base: Octets,
    pub scope: i64,
    pub deref: i64,
    pub size_limit: i64,
    pub time_limit: i64,
    pub types_only: bool,
    /// RFC 4515 rendering of the filter.
    pub filter: String,
    /// The filter element as received.
    pub filter_raw: Octets,
    pub filter_parsed: Filter,
    pub attributes: Vec<Octets>,
    pub controls: Vec<Control>,
    pub identity: IdentityClass,
    pub principal: Option<String>,
    pub outcome: Outcome,
    pub result_code: i64,
    pub root_dse: bool,
    pub entries: u64,
    pub references: u64,
    /// Count of returned entries per objectClass value (lower-cased).
    pub object_classes: BTreeMap<String, u64>,
    /// Sensitive attributes (schema flag) that were returned.
    pub sensitive_attributes: BTreeSet<String>,
    /// Honeytokens read by this search.
    pub honeytokens: BTreeSet<String>,
    /// Enumeration shapes recognised in the request (heuristics).
    pub shapes: Vec<String>,
    /// Paged search: requested page size.
    pub page_size: Option<u32>,
    /// Paged search: whether a cookie for a further page was returned.
    pub more_pages: bool,
    /// Entries examined.
    pub examined: u64,
    /// The client abandoned the search while it streamed.
    pub abandoned: bool,
}

/// A write attempt.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WriteEvent {
    pub message_id: i64,
    /// `add`, `modify`, `delete` or `modify_dn`.
    pub op: String,
    pub dn: Octets,
    /// Attributes and values sent (adds and modifies), with the modify operation code as
    /// the first element of each pair (`-1` for adds).
    pub changes: Vec<(i64, PartialAttribute)>,
    pub new_rdn: Option<Octets>,
    pub new_superior: Option<Octets>,
    pub accepted: bool,
    pub outcome: Outcome,
    pub result_code: i64,
    pub principal: Option<String>,
    /// Request controls as received.
    #[serde(default)]
    pub controls: Vec<Control>,
    /// Attributes the schema calls sensitive that a pre-read or post-read disclosed.
    #[serde(default)]
    pub sensitive_attributes: BTreeSet<String>,
}

/// One thing that happened on a connection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum LdapEvent {
    Connected {
        tls: bool,
    },
    TlsStarted {
        message_id: i64,
        tls: TlsSummary,
        pipelined_bytes: usize,
        pipelined: PipelinedAction,
    },
    TlsFailed {
        message_id: i64,
        reason: String,
    },
    Bind(BindEvent),
    Search(Box<SearchEvent>),
    Compare {
        message_id: i64,
        dn: Octets,
        attribute: Octets,
        value: Octets,
        outcome: Outcome,
        result_code: i64,
    },
    HoneytokenRead {
        message_id: i64,
        token: String,
        dn: String,
        attribute: Option<String>,
        /// `search`, `compare` or `cldap`.
        via: String,
    },
    Extended {
        message_id: i64,
        oid: Octets,
        kind: String,
        value: Option<Octets>,
        outcome: Outcome,
        result_code: i64,
    },
    PasswordModify {
        message_id: i64,
        user_identity: Option<Octets>,
        credential: CapturedCredential,
        /// The password the server generated, or `*` for every byte of the one the client
        /// sent: that one is in a [`LdapEvent::PasswordWrite`] of its own.
        new_password: Option<Octets>,
        outcome: Outcome,
    },
    /// A password written through an add or modify of a password attribute.
    PasswordWrite {
        message_id: i64,
        dn: Octets,
        attribute: String,
        credential: CapturedCredential,
    },
    Write(Box<WriteEvent>),
    Abandon {
        message_id: i64,
        target: i64,
        effective: bool,
    },
    Unbind {
        message_id: i64,
    },
    /// A connectionless root query.
    Cldap {
        peer: std::net::SocketAddr,
        message_id: Option<i64>,
        filter: Option<String>,
        attributes: Vec<Octets>,
        /// `answered`, `rate_limited`, `amplification_bounded`, `refused`, `malformed`.
        outcome: String,
        request_bytes: usize,
        response_bytes: usize,
    },
    Anomaly {
        kind: AnomalyKind,
        message_id: Option<i64>,
        detail: String,
        deviations: Vec<Deviation>,
        raw: Octets,
    },
}

/// Why a connection ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum EndReason {
    ClientClosed,
    Unbind,
    IdleTimeout,
    LifetimeExceeded,
    MaxOperations,
    Malformed,
    TlsFailed,
    StartTlsPipelined,
    SaslLayer,
    /// The persona closes the connection instead of answering the request.
    Refused,
    Io {
        error: String,
    },
    /// Still running (never returned).
    Open,
}

/// Per-connection summary returned by [`crate::serve_connection`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LdapSummary {
    pub messages: u64,
    pub binds: u32,
    pub successful_binds: u32,
    pub principal: Option<String>,
    pub searches: u32,
    pub entries_returned: u64,
    pub writes: u32,
    pub tls: bool,
    pub anomalies: u32,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// Largest single write to the transport (a bound on per-message memory).
    pub largest_write: usize,
    pub shapes: BTreeSet<String>,
    pub honeytokens: BTreeSet<String>,
    pub end: EndReason,
}

impl Default for LdapSummary {
    fn default() -> Self {
        Self {
            messages: 0,
            binds: 0,
            successful_binds: 0,
            principal: None,
            searches: 0,
            entries_returned: 0,
            writes: 0,
            tls: false,
            anomalies: 0,
            bytes_in: 0,
            bytes_out: 0,
            largest_write: 0,
            shapes: BTreeSet::new(),
            honeytokens: BTreeSet::new(),
            end: EndReason::Open,
        }
    }
}

/// What the engine needs from its caller.
pub trait LdapHandler: Send + Sync + 'static {
    /// Receives every event, in order. Must not block.
    fn event(&self, conn: &ConnInfo, event: LdapEvent);
    /// The directory served.
    fn directory(&self) -> &dyn DirectoryStore;
    /// Decides every bind.
    fn auth_policy(&self) -> &dyn AuthPolicy;
    /// Token exchanges for SASL negotiate/NTLM mechanisms (`None`: not offered).
    fn token_exchange(&self) -> Option<&dyn TokenExchangeFactory>;
    /// TLS for StartTLS (`None`: not offered).
    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader>;
    /// The `tls-server-end-point` hash (RFC 5929) of the certificate presented to this
    /// connection, to judge channel-binding tokens against (`None`: not judged).
    fn tls_server_end_point(&self, _conn: &ConnInfo) -> Option<Vec<u8>> {
        None
    }
    /// Per-principal write overlay shared across connections (`None`: writes refused).
    fn overlay(&self) -> Option<&WriteOverlay>;
    /// Who is on this connection, for what only its author may meet: a password written
    /// through the overlay is accepted at that author's next bind, and the one it
    /// replaced refused, for them alone. By default the source address; a caller that
    /// knows the actor behind several addresses answers with that.
    fn author(&self, conn: &ConnInfo) -> String {
        conn.peer.ip().to_string()
    }
    /// Enumeration-shape table (`None`: no recognition).
    fn shapes(&self) -> Option<&EnumerationShapes>;
}

/// Event sink of a [`BasicHandler`].
pub type EventSink = Arc<dyn Fn(&ConnInfo, LdapEvent) + Send + Sync>;

/// A ready-made [`LdapHandler`].
pub struct BasicHandler {
    directory: Arc<dyn DirectoryStore>,
    auth: Arc<dyn AuthPolicy>,
    tokens: Option<Arc<dyn TokenExchangeFactory>>,
    tls: Option<Arc<dyn TlsUpgrader>>,
    tls_end_point: Option<Vec<u8>>,
    overlay: Option<Arc<WriteOverlay>>,
    shapes: Option<Arc<EnumerationShapes>>,
    sink: EventSink,
}

impl fmt::Debug for BasicHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BasicHandler")
            .field("entries", &self.directory.len())
            .field("tokens", &self.tokens.is_some())
            .field("tls", &self.tls.is_some())
            .field("overlay", &self.overlay.is_some())
            .finish_non_exhaustive()
    }
}

impl BasicHandler {
    /// A handler serving `directory` and deciding binds with `auth`; events are dropped.
    pub fn new(directory: Arc<dyn DirectoryStore>, auth: Arc<dyn AuthPolicy>) -> Self {
        Self {
            directory,
            auth,
            tokens: None,
            tls: None,
            tls_end_point: None,
            overlay: None,
            shapes: None,
            sink: Arc::new(|_, _| {}),
        }
    }

    /// Offers token exchanges.
    pub fn with_token_exchange(mut self, f: Arc<dyn TokenExchangeFactory>) -> Self {
        self.tokens = Some(f);
        self
    }

    /// Offers StartTLS.
    pub fn with_tls(mut self, t: Arc<dyn TlsUpgrader>) -> Self {
        self.tls = Some(t);
        self
    }

    /// Judges channel-binding tokens against `hash`, the `tls-server-end-point` hash of the
    /// certificate the decoy presents.
    pub fn with_tls_server_end_point(mut self, hash: Vec<u8>) -> Self {
        self.tls_end_point = Some(hash);
        self
    }

    /// Accepts writes into `overlay`.
    pub fn with_overlay(mut self, o: Arc<WriteOverlay>) -> Self {
        self.overlay = Some(o);
        self
    }

    /// Recognises enumeration shapes.
    pub fn with_shapes(mut self, s: Arc<EnumerationShapes>) -> Self {
        self.shapes = Some(s);
        self
    }

    /// Sends events to `sink`.
    pub fn with_sink(mut self, sink: EventSink) -> Self {
        self.sink = sink;
        self
    }
}

impl LdapHandler for BasicHandler {
    fn event(&self, conn: &ConnInfo, event: LdapEvent) {
        (self.sink)(conn, event);
    }

    fn directory(&self) -> &dyn DirectoryStore {
        self.directory.as_ref()
    }

    fn tls_server_end_point(&self, _conn: &ConnInfo) -> Option<Vec<u8>> {
        self.tls_end_point.clone()
    }

    fn auth_policy(&self) -> &dyn AuthPolicy {
        self.auth.as_ref()
    }

    fn token_exchange(&self) -> Option<&dyn TokenExchangeFactory> {
        self.tokens.as_deref()
    }

    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader> {
        self.tls.as_deref()
    }

    fn overlay(&self) -> Option<&WriteOverlay> {
        self.overlay.as_deref()
    }

    fn shapes(&self) -> Option<&EnumerationShapes> {
        self.shapes.as_deref()
    }
}
