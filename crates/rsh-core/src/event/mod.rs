//! The event model (docs/06 §2).
//!
//! An [`Event`] is one JSON document shaped like the Elastic Common Schema: `@timestamp`,
//! `event`, `source`, `destination`, `network`, the ECS protocol objects (`tls`, `http`, `url`,
//! `dns`, `user`, `process`, `file`…), and the `rshoney` object for everything ECS has no field
//! for. `event.dataset` ([`Dataset`]) says which sections carry the payload; [`Payload`] is the
//! typed view of those sections, used to build events ([`Event::from_payload`]) and to read them
//! back ([`Event::payload`]).
//!
//! **Lossless round trip.** Every object keeps the keys it does not know in an `extra` map, so a
//! document produced by a newer writer survives a read and a write by this version. The only
//! normalisations are: an explicit `null` on a known optional field is read as absent (except the
//! tri-state fields of [`Attribution`]), timestamps are re-spelled canonically (see
//! [`Timestamp`]), and IP addresses are re-spelled in their standard form.
//!
//! **Validation is separate from parsing.** Identifier references are plain strings on the wire,
//! so an event with a malformed identifier still parses (and can be quarantined with its
//! content). [`Event::validate`] reports what is wrong.

pub mod credential;
pub mod ecs;
pub mod flat;
pub mod payload;
pub mod rshoney;

use std::net::SocketAddr;

use rsh_base::{ConnInfo, Transport};
use serde::{Deserialize, Serialize};

use crate::digest::is_sha256_hex;
use crate::ids::{
    ActorId, AlertId, ArtifactId, CaseId, DecoyId, HoneytokenId, SensorId, SessionId, TransactionId,
};
use crate::macros::closed_enum;
use crate::ports::{PortError, SecretBox};
use crate::profile_ref::ProfileRef;
use crate::timestamp::Timestamp;

pub use credential::{
    AuthResult, CredentialAttempt, CredentialDetail, SealedSecret, SecretField, SecretKind,
};
pub use ecs::*;
pub use flat::{Column, ColumnType, FlatRow, FlatValue, columns};
pub use payload::*;
pub use rshoney::*;

/// Unknown keys of an object, kept verbatim.
pub type Extra = serde_json::Map<String, serde_json::Value>;

closed_enum! {
    /// `event.dataset`: which payload the event carries.
    pub enum Dataset {
        /// Connection opened or closed.
        Connection => "rshoney.connection",
        /// TLS handshake.
        Tls => "rshoney.tls",
        /// HTTP transaction.
        Http => "rshoney.http",
        /// One command of a line protocol (SMTP, FTP, POP3, IMAP, Telnet).
        Line => "rshoney.line",
        /// SSH key exchange, authentication step, channel or exec.
        Ssh => "rshoney.ssh",
        /// RDP negotiation and connection.
        Rdp => "rshoney.rdp",
        /// SMB negotiation, session, tree and file operations.
        Smb => "rshoney.smb",
        /// IKE / IPsec negotiation.
        Ike => "rshoney.ike",
        /// SNMP request.
        Snmp => "rshoney.snmp",
        /// LDAP operation.
        Ldap => "rshoney.ldap",
        /// Database protocol command (MySQL, PostgreSQL, TDS, Redis…).
        Database => "rshoney.db",
        /// DNS query.
        Dns => "rshoney.dns",
        /// Credential attempt.
        Credential => "rshoney.credential",
        /// Command in a shell, CLI or webshell.
        Command => "rshoney.command",
        /// File artifact (upload or fetch).
        File => "rshoney.file",
        /// Outbound attempt from a twin.
        Outbound => "rshoney.outbound",
        /// Honeytoken emitted or tripped.
        Honeytoken => "rshoney.honeytoken",
        /// Twin lifecycle.
        Twin => "rshoney.twin",
        /// Alert raised.
        Alert => "rshoney.alert",
        /// Protocol anomaly.
        Anomaly => "rshoney.anomaly",
        /// Sensor tunnel and decoy address lifecycle: sensors authorised, up, down, roamed,
        /// revoked, heartbeats, address conflicts, decoy hosts started and stopped.
        Tunnel => "rshoney.tunnel",
    }
}

impl Dataset {
    /// Dotted path of the section that must be present for this dataset.
    pub fn primary_section(self) -> &'static str {
        match self {
            Dataset::Connection => "rshoney.connection",
            Dataset::Tls => "tls",
            Dataset::Http => "http",
            Dataset::Line => "rshoney.line",
            Dataset::Ssh => "rshoney.ssh",
            Dataset::Rdp => "rshoney.rdp",
            Dataset::Smb => "rshoney.smb",
            Dataset::Ike => "rshoney.ike",
            Dataset::Snmp => "rshoney.snmp",
            Dataset::Ldap => "rshoney.ldap",
            Dataset::Database => "rshoney.db",
            Dataset::Dns => "dns",
            Dataset::Credential => "rshoney.credential",
            Dataset::Command => "process",
            Dataset::File => "file",
            Dataset::Outbound => "rshoney.outbound",
            Dataset::Honeytoken => "rshoney.honeytoken",
            Dataset::Twin => "rshoney.twin",
            Dataset::Alert => "rshoney.alert",
            Dataset::Anomaly => "rshoney.anomaly",
            Dataset::Tunnel => "rshoney.tunnel",
        }
    }

    /// Default ECS `event.kind`.
    pub fn default_kind(self) -> EventKind {
        match self {
            Dataset::Alert => EventKind::Alert,
            Dataset::Twin => EventKind::State,
            _ => EventKind::Event,
        }
    }

    /// Default ECS `event.category`.
    pub fn default_categories(self) -> Vec<EventCategory> {
        use EventCategory as C;
        match self {
            Dataset::Http => vec![C::Network, C::Web],
            Dataset::Line
            | Dataset::Connection
            | Dataset::Tls
            | Dataset::Ssh
            | Dataset::Rdp
            | Dataset::Smb
            | Dataset::Ike
            | Dataset::Snmp
            | Dataset::Ldap
            | Dataset::Dns
            | Dataset::Outbound
            | Dataset::Anomaly
            | Dataset::Tunnel => vec![C::Network],
            Dataset::Database => vec![C::Database, C::Network],
            Dataset::Credential => vec![C::Authentication],
            Dataset::Command => vec![C::Process],
            Dataset::File => vec![C::File],
            Dataset::Honeytoken => vec![C::Threat],
            Dataset::Twin => vec![C::Host],
            Dataset::Alert => vec![C::IntrusionDetection],
        }
    }

    /// Default ECS `event.type` (refined by [`Event::from_payload`] where the payload says more).
    pub fn default_types(self) -> Vec<EventType> {
        use EventType as T;
        match self {
            Dataset::Connection => vec![T::Connection],
            Dataset::Http | Dataset::Database => vec![T::Access],
            Dataset::Credential | Dataset::Command => vec![T::Start],
            Dataset::File => vec![T::Creation],
            Dataset::Outbound => vec![T::Connection],
            Dataset::Honeytoken => vec![T::Indicator],
            Dataset::Twin => vec![T::Change],
            Dataset::Alert | Dataset::Anomaly | Dataset::Tunnel => vec![T::Info],
            _ => vec![T::Protocol],
        }
    }

    /// ECS `network.protocol` implied by the dataset, when there is exactly one.
    pub fn network_protocol(self) -> Option<&'static str> {
        match self {
            Dataset::Http => Some("http"),
            Dataset::Ssh => Some("ssh"),
            Dataset::Rdp => Some("rdp"),
            Dataset::Smb => Some("smb"),
            Dataset::Ike => Some("ike"),
            Dataset::Snmp => Some("snmp"),
            Dataset::Ldap => Some("ldap"),
            Dataset::Dns => Some("dns"),
            _ => None,
        }
    }
}

/// ECS `event`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct EventMeta {
    /// Which payload the event carries.
    pub dataset: Dataset,
    /// ECS kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<EventKind>,
    /// ECS categories.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<Vec<EventCategory>>,
    /// ECS types.
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub event_type: Option<Vec<EventType>>,
    /// Action, free text in kebab case (`ssh-kex`, `connection-closed`…).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// Outcome.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<EventOutcome>,
    /// Unique event identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Producing module (`farm`, `twin-relay`, `workers`…).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    /// Sequence number assigned by the producer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,
    /// Numeric severity as the SIEM expects it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<i64>,
    /// Duration in nanoseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration: Option<u64>,
    /// When the producer created the event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<Timestamp>,
    /// When the pipeline ingested it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingested: Option<Timestamp>,
    /// Start of the activity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<Timestamp>,
    /// End of the activity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<Timestamp>,
    /// Reason, free text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Keys this version does not know, kept verbatim.
    #[serde(flatten)]
    pub extra: Extra,
}

impl EventMeta {
    /// A meta block for `dataset` with its default kind, categories and types.
    pub fn for_dataset(dataset: Dataset) -> Self {
        Self {
            dataset,
            kind: Some(dataset.default_kind()),
            category: Some(dataset.default_categories()),
            event_type: Some(dataset.default_types()),
            action: None,
            outcome: None,
            id: None,
            module: None,
            sequence: None,
            severity: None,
            duration: None,
            created: None,
            ingested: None,
            start: None,
            end: None,
            reason: None,
            extra: Extra::new(),
        }
    }
}

/// One RSHoney event. See the [module documentation](self).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(
    title = "RSHoney event",
    description = "One RSHoney event (docs/06 §2): an Elastic Common Schema document with an `rshoney` namespace for what ECS has no field for. `event.dataset` names the payload; unknown keys are allowed at every level and must be preserved."
)]
pub struct Event {
    /// When the activity happened.
    #[serde(rename = "@timestamp")]
    pub timestamp: Timestamp,
    /// Event metadata, including the dataset.
    pub event: EventMeta,
    /// The attacker side (or the twin, for outbound attempts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Endpoint>,
    /// The decoy side (or the target, for outbound attempts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<Endpoint>,
    /// Network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<Network>,
    /// Values to pivot on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub related: Option<Related>,
    /// TLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<Tls>,
    /// HTTP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<Http>,
    /// URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<Url>,
    /// User agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<UserAgent>,
    /// User.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<User>,
    /// DNS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<Dns>,
    /// Process (commands).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<Process>,
    /// File.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<File>,
    /// E-mail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<Email>,
    /// Rule (alerts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<Rule>,
    /// RSHoney namespace.
    pub rshoney: Rshoney,
    /// Top-level keys this version does not know, kept verbatim.
    #[serde(flatten)]
    pub extra: Extra,
}

/// Limits applied when reading events from untrusted bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventLimits {
    /// Largest accepted JSON document, in bytes.
    pub max_json_bytes: usize,
}

impl Default for EventLimits {
    /// 1 MiB.
    fn default() -> Self {
        Self {
            max_json_bytes: 1 << 20,
        }
    }
}

/// Why an event could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum EventError {
    /// The document exceeds [`EventLimits::max_json_bytes`].
    #[error("event of {size} bytes exceeds the {limit}-byte limit")]
    TooLarge {
        /// Size of the input.
        size: usize,
        /// Configured limit.
        limit: usize,
    },
    /// The JSON is malformed or does not match the model; `path` locates the problem.
    #[error("invalid event at `{path}`: {message}")]
    Json {
        /// Dotted path of the offending field (`.` for the root).
        path: String,
        /// Parser message.
        message: String,
    },
}

/// Severity of a validation issue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueSeverity {
    /// The event should be quarantined.
    Error,
    /// The event is usable but something is off.
    Warning,
}

/// One problem found by [`Event::validate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issue {
    /// Error or warning.
    pub severity: IssueSeverity,
    /// Dotted path of the field.
    pub path: String,
    /// What is wrong.
    pub message: String,
}

impl Event {
    /// An event of `dataset` at `timestamp`, with default ECS kind, categories and types and an
    /// empty `rshoney` block. Prefer [`Event::from_payload`].
    pub fn new(timestamp: Timestamp, dataset: Dataset) -> Self {
        let mut event = Self {
            timestamp,
            event: EventMeta::for_dataset(dataset),
            source: None,
            destination: None,
            network: None,
            related: None,
            tls: None,
            http: None,
            url: None,
            user_agent: None,
            user: None,
            dns: None,
            process: None,
            file: None,
            email: None,
            rule: None,
            rshoney: Rshoney::default(),
            extra: Extra::new(),
        };
        if let Some(protocol) = dataset.network_protocol() {
            event.network_mut().protocol = Some(protocol.to_owned());
        }
        event
    }

    /// The dataset.
    pub fn dataset(&self) -> Dataset {
        self.event.dataset
    }

    /// Fills `source`, `destination`, `network.transport`, `tls`, `rshoney.decoy.id` and
    /// `rshoney.session.id` from the connection an engine was handed.
    pub fn with_conn(mut self, conn: &ConnInfo) -> Self {
        self.set_conn(conn);
        self
    }

    /// See [`Event::with_conn`].
    pub fn set_conn(&mut self, conn: &ConnInfo) {
        fn endpoint(e: &mut Option<Endpoint>, addr: SocketAddr) {
            let e = e.get_or_insert_with(Endpoint::default);
            e.ip = Some(addr.ip());
            e.port = Some(addr.port());
        }
        endpoint(&mut self.source, conn.peer);
        endpoint(&mut self.destination, conn.local);
        let net = self.network_mut();
        net.transport = Some(
            match conn.transport {
                Transport::Tcp => "tcp",
                Transport::Udp => "udp",
            }
            .to_owned(),
        );
        net.network_type = Some(if conn.peer.is_ipv4() { "ipv4" } else { "ipv6" }.to_owned());
        if let Some(summary) = &conn.tls {
            let tls = self.tls.get_or_insert_with(Tls::default);
            let (family, version) = split_tls_version(&summary.version);
            tls.version_protocol = Some(family);
            tls.version = Some(version);
            if !summary.cipher_suite.is_empty() {
                tls.cipher = Some(summary.cipher_suite.clone());
            }
            if let Some(alpn) = &summary.alpn {
                tls.next_protocol = Some(alpn.clone());
            }
            if let Some(sni) = &summary.sni {
                tls.client
                    .get_or_insert_with(TlsClient::default)
                    .server_name = Some(sni.clone());
            }
            tls.established = Some(true);
        }
        self.rshoney
            .decoy
            .get_or_insert_with(DecoyBlock::default)
            .id = Some(conn.decoy_id.clone());
        self.rshoney
            .session
            .get_or_insert_with(SessionBlock::default)
            .id = Some(conn.session_id.clone());
    }

    /// `network`, created if absent.
    pub fn network_mut(&mut self) -> &mut Network {
        self.network.get_or_insert_with(Network::default)
    }

    /// `rshoney.decoy`, created if absent.
    pub fn decoy_mut(&mut self) -> &mut DecoyBlock {
        self.rshoney.decoy.get_or_insert_with(DecoyBlock::default)
    }

    /// `rshoney.response`, created if absent.
    pub fn response_mut(&mut self) -> &mut ResponseBlock {
        self.rshoney
            .response
            .get_or_insert_with(ResponseBlock::default)
    }

    /// `rshoney.attribution`, created if absent.
    pub fn attribution_mut(&mut self) -> &mut Attribution {
        self.rshoney
            .attribution
            .get_or_insert_with(Attribution::default)
    }

    /// Reads an event from untrusted JSON bytes.
    pub fn from_json_slice(bytes: &[u8], limits: &EventLimits) -> Result<Self, EventError> {
        if bytes.len() > limits.max_json_bytes {
            return Err(EventError::TooLarge {
                size: bytes.len(),
                limit: limits.max_json_bytes,
            });
        }
        let mut de = serde_json::Deserializer::from_slice(bytes);
        let event: Event =
            serde_path_to_error::deserialize(&mut de).map_err(|e| EventError::Json {
                path: e.path().to_string(),
                message: e.inner().to_string(),
            })?;
        de.end().map_err(|e| EventError::Json {
            path: ".".to_owned(),
            message: e.to_string(),
        })?;
        Ok(event)
    }

    /// Reads an event from an already-parsed JSON value.
    pub fn from_json_value(value: serde_json::Value) -> Result<Self, EventError> {
        serde_path_to_error::deserialize(value).map_err(|e| EventError::Json {
            path: e.path().to_string(),
            message: e.inner().to_string(),
        })
    }

    /// The event as a JSON value.
    pub fn to_json_value(&self) -> serde_json::Value {
        // Serialising this model cannot fail: every map key is a string and non-finite floats
        // become `null`.
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }

    /// The event as compact JSON text.
    pub fn to_json_string(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// Seals every clear secret the event carries (today: the credential secret).
    pub async fn seal_secrets(&mut self, secret_box: &dyn SecretBox) -> Result<bool, PortError> {
        match self.rshoney.credential.as_mut() {
            Some(c) => c.seal(secret_box).await,
            None => Ok(false),
        }
    }

    /// True when the event carries a secret in clear.
    pub fn has_clear_secret(&self) -> bool {
        self.rshoney
            .credential
            .as_ref()
            .is_some_and(CredentialDetail::has_clear_secret)
    }

    /// A copy with every clear secret replaced by `redacted`.
    pub fn redacted(&self) -> Event {
        let mut copy = self.clone();
        if let Some(c) = copy.rshoney.credential.as_mut() {
            c.redact_clear_secret();
        }
        copy
    }

    /// Checks identifiers, scores, digests, dataset sections and secrets. Parsing already
    /// guarantees types; this checks values.
    pub fn validate(&self) -> Vec<Issue> {
        let mut v = Validator::default();
        let ds = self.dataset();
        if self.payload().is_none() {
            v.error(
                ds.primary_section(),
                format!("dataset {ds} requires `{}`", ds.primary_section()),
            );
        }
        let r = &self.rshoney;
        if let Some(d) = &r.decoy {
            v.id::<DecoyId>("rshoney.decoy.id", d.id.as_deref());
            if let Some(p) = &d.profile
                && p.parse::<ProfileRef>().is_err()
            {
                v.error("rshoney.decoy.profile", "expected `name@version`");
            }
        }
        if let Some(s) = &r.sensor {
            v.id::<SensorId>("rshoney.sensor.id", s.id.as_deref());
        }
        if let Some(s) = &r.session {
            v.id::<SessionId>("rshoney.session.id", s.id.as_deref());
        }
        if let Some(t) = &r.transaction {
            v.id::<TransactionId>("rshoney.transaction.id", t.id.as_deref());
        }
        if let Some(a) = &r.actor {
            v.id::<ActorId>("rshoney.actor.id", a.id.as_deref());
            v.unit("rshoney.actor.confidence", a.confidence);
        }
        if let Some(a) = &r.attribution {
            v.unit("rshoney.attribution.confidence", a.confidence.flatten());
            for cve in a.vuln.iter().flatten() {
                if !looks_like_cve(cve) {
                    v.warning(
                        "rshoney.attribution.vuln",
                        format!("`{}` is not a CVE identifier", truncate(cve)),
                    );
                }
            }
            for t in a.technique.iter().flatten() {
                if !looks_like_attack_technique(t) {
                    v.warning(
                        "rshoney.attribution.technique",
                        format!("`{}` is not an ATT&CK technique identifier", truncate(t)),
                    );
                }
            }
        }
        v.unit("rshoney.novelty", r.novelty);
        if let Some(c) = &r.capture {
            v.sha(
                "rshoney.capture.request_body_sha256",
                c.request_body_sha256.as_deref(),
            );
            v.sha(
                "rshoney.capture.response_body_sha256",
                c.response_body_sha256.as_deref(),
            );
        }
        if let Some(t) = &r.tls {
            v.object("rshoney.tls.client_hello", t.client_hello.as_ref());
        }
        if let Some(s) = &r.ssh {
            v.object(
                "rshoney.ssh.kex.raw",
                s.kex.as_ref().and_then(|k| k.raw.as_ref()),
            );
        }
        if let Some(c) = &r.command {
            v.object("rshoney.command.output", c.output.as_ref());
        }
        if let Some(a) = &r.artifact {
            v.id::<ArtifactId>("rshoney.artifact.id", a.id.as_deref());
            v.object("rshoney.artifact.object", a.object.as_ref());
        }
        if let Some(h) = &r.honeytoken {
            v.id::<HoneytokenId>("rshoney.honeytoken.id", h.id.as_deref());
            v.id::<DecoyId>(
                "rshoney.honeytoken.planted_decoy",
                h.planted_decoy.as_deref(),
            );
            v.id::<SessionId>(
                "rshoney.honeytoken.planted_session",
                h.planted_session.as_deref(),
            );
        }
        if let Some(a) = &r.alert {
            v.id::<AlertId>("rshoney.alert.id", a.id.as_deref());
            v.id::<CaseId>("rshoney.alert.case_id", a.case_id.as_deref());
            for s in a.sessions.iter().flatten() {
                v.id::<SessionId>("rshoney.alert.sessions", Some(s));
            }
            for s in a.actors.iter().flatten() {
                v.id::<ActorId>("rshoney.alert.actors", Some(s));
            }
        }
        if self.has_clear_secret() {
            v.warning(
                "rshoney.credential.secret",
                "secret in clear: seal it before storage or publication",
            );
        }
        if let Some(sha) = self
            .file
            .as_ref()
            .and_then(|f| f.hash.as_ref())
            .and_then(|h| h.sha256.as_deref())
            && !is_sha256_hex(sha)
        {
            v.error(
                "file.hash.sha256",
                "expected 64 lower-case hexadecimal characters",
            );
        }
        for (path, e) in [("source", &self.source), ("destination", &self.destination)] {
            if let Some(p) = e
                .as_ref()
                .and_then(|e| e.geo.as_ref())
                .and_then(|g| g.location.as_ref())
            {
                let lat_ok = p
                    .lat
                    .is_none_or(|x| x.is_finite() && (-90.0..=90.0).contains(&x));
                let lon_ok = p
                    .lon
                    .is_none_or(|x| x.is_finite() && (-180.0..=180.0).contains(&x));
                if !lat_ok || !lon_ok {
                    v.error(
                        format!("{path}.geo.location"),
                        "latitude or longitude out of range",
                    );
                }
            }
        }
        v.issues
    }
}

fn split_tls_version(v: &str) -> (String, String) {
    for (prefix, family) in [
        ("TLSv", "tls"),
        ("TLS ", "tls"),
        ("SSLv", "ssl"),
        ("DTLSv", "dtls"),
    ] {
        if let Some(rest) = v.strip_prefix(prefix) {
            return (family.to_owned(), rest.to_owned());
        }
    }
    ("tls".to_owned(), v.to_owned())
}

fn truncate(s: &str) -> String {
    s.chars().take(64).collect()
}

/// `CVE-YYYY-NNNN…`.
fn looks_like_cve(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("CVE-") else {
        return false;
    };
    let Some((year, number)) = rest.split_once('-') else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && (4..=19).contains(&number.len())
        && number.bytes().all(|b| b.is_ascii_digit())
}

/// `TNNNN` or `TNNNN.NNN`.
fn looks_like_attack_technique(s: &str) -> bool {
    let Some(rest) = s.strip_prefix('T') else {
        return false;
    };
    let (main, sub) = match rest.split_once('.') {
        Some((m, s)) => (m, Some(s)),
        None => (rest, None),
    };
    main.len() == 4
        && main.bytes().all(|b| b.is_ascii_digit())
        && sub.is_none_or(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()))
}

#[derive(Default)]
struct Validator {
    issues: Vec<Issue>,
}

impl Validator {
    fn error(&mut self, path: impl Into<String>, message: impl Into<String>) {
        self.issues.push(Issue {
            severity: IssueSeverity::Error,
            path: path.into(),
            message: message.into(),
        });
    }

    fn warning(&mut self, path: impl Into<String>, message: impl Into<String>) {
        self.issues.push(Issue {
            severity: IssueSeverity::Warning,
            path: path.into(),
            message: message.into(),
        });
    }

    fn id<T: std::str::FromStr<Err = crate::ids::IdError>>(
        &mut self,
        path: &str,
        value: Option<&str>,
    ) {
        if let Some(s) = value
            && let Err(e) = s.parse::<T>()
        {
            self.error(path, format!("invalid identifier: {e}"));
        }
    }

    fn unit(&mut self, path: &str, value: Option<f64>) {
        if let Some(x) = value
            && !(x.is_finite() && (0.0..=1.0).contains(&x))
        {
            self.error(path, "expected a number in [0, 1]");
        }
    }

    fn sha(&mut self, path: &str, value: Option<&str>) {
        if let Some(s) = value
            && !is_sha256_hex(s)
        {
            self.error(path, "expected 64 lower-case hexadecimal characters");
        }
    }

    fn object(&mut self, path: &str, value: Option<&ObjectRef>) {
        if let Some(o) = value {
            self.sha(&format!("{path}.sha256"), o.sha256.as_deref());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cve_and_technique_shapes() {
        assert!(looks_like_cve("CVE-2024-21762"));
        assert!(!looks_like_cve("CVE-24-1"));
        assert!(!looks_like_cve("cve-2024-21762"));
        assert!(looks_like_attack_technique("T1190"));
        assert!(looks_like_attack_technique("T1059.004"));
        assert!(!looks_like_attack_technique("T119"));
        assert!(!looks_like_attack_technique("T1059.4"));
    }

    #[test]
    fn tls_version_split() {
        assert_eq!(split_tls_version("TLSv1.2"), ("tls".into(), "1.2".into()));
        assert_eq!(split_tls_version("SSLv3"), ("ssl".into(), "3".into()));
        assert_eq!(split_tls_version("1.3"), ("tls".into(), "1.3".into()));
    }

    #[test]
    fn with_conn_fills_endpoints() {
        let mut conn = ConnInfo::for_test();
        conn.tls = Some(rsh_base::TlsSummary {
            version: "TLSv1.3".into(),
            cipher_suite: "TLS_AES_128_GCM_SHA256".into(),
            sni: Some("vpn.example.org".into()),
            alpn: Some("http/1.1".into()),
        });
        let e = Event::new(Timestamp::UNIX_EPOCH, Dataset::Http).with_conn(&conn);
        let src = e.source.as_ref().unwrap();
        assert_eq!(src.ip, Some(conn.peer.ip()));
        assert_eq!(src.port, Some(51844));
        assert_eq!(e.destination.as_ref().unwrap().port, Some(443));
        let net = e.network.as_ref().unwrap();
        assert_eq!(net.transport.as_deref(), Some("tcp"));
        assert_eq!(net.protocol.as_deref(), Some("http"));
        let tls = e.tls.as_ref().unwrap();
        assert_eq!(tls.version.as_deref(), Some("1.3"));
        assert_eq!(
            tls.client.as_ref().unwrap().server_name.as_deref(),
            Some("vpn.example.org")
        );
        assert_eq!(
            e.rshoney.decoy.as_ref().unwrap().id.as_deref(),
            Some("dcy_test")
        );
    }
}
