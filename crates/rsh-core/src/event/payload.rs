//! Typed per-dataset payloads.
//!
//! A [`Payload`] is the dataset-specific content of an event, gathered in one value. It is how
//! the farm builds events from an engine's own event enum ([`Event::from_payload`]) and how a
//! worker reads one back with a `match` ([`Event::payload`]). On the wire the payload is spread
//! over ECS objects and `rshoney.*` sections; the table in the crate README lists where each
//! payload goes.

use crate::event::credential::{AuthResult, CredentialAttempt};
use crate::event::ecs::{
    Dns, Email, Endpoint, EventOutcome, EventType, File, Http, Network, Process, Rule, Tls, Url,
    UserAgent,
};
use crate::event::rshoney::{
    AlertDetail, AnomalyDetail, ArtifactDetail, CommandDetail, ConnectionDetail, ConnectionPhase,
    DatabaseDetail, HoneytokenAction, HoneytokenDetail, HttpDetail, IkeDetail, LdapDetail,
    LineDetail, OutboundDetail, OutboundVerdict, RdpDetail, SensorBlock, SmbDetail, SnmpDetail,
    SshDetail, TlsDetail, TunnelDetail, TwinDetail,
};
use crate::event::{Dataset, Event, EventKind};
use crate::timestamp::Timestamp;

/// Connection opened or closed. Byte counts go to ECS `source.bytes` / `destination.bytes`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ConnectionEvent {
    /// `rshoney.connection`.
    pub detail: ConnectionDetail,
    /// Bytes sent by the client (`source.bytes`).
    pub client_bytes: Option<u64>,
    /// Bytes sent by the decoy (`destination.bytes`).
    pub server_bytes: Option<u64>,
    /// Connection duration in nanoseconds (`event.duration`), on close.
    pub duration_ns: Option<u64>,
}

/// TLS handshake: ECS `tls` plus `rshoney.tls`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TlsHandshake {
    /// ECS `tls`: negotiated parameters and fingerprints.
    pub tls: Tls,
    /// `rshoney.tls`: raw client hello reference and offered lists.
    pub detail: Option<TlsDetail>,
}

/// HTTP transaction: ECS `http`, `url`, `user_agent`, plus `rshoney.http`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HttpTransaction {
    /// ECS `http`.
    pub http: Http,
    /// ECS `url`.
    pub url: Option<Url>,
    /// ECS `user_agent`.
    pub user_agent: Option<UserAgent>,
    /// `rshoney.http`.
    pub detail: Option<HttpDetail>,
}

/// One line-protocol command: `rshoney.line`, plus ECS `email` for a submitted message.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LineCommand {
    /// `rshoney.line`.
    pub line: LineDetail,
    /// ECS `email`.
    pub email: Option<Email>,
}

/// File artifact: ECS `file` plus `rshoney.artifact`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FileArtifact {
    /// ECS `file`: names and hashes.
    pub file: File,
    /// `rshoney.artifact`: origin and storage.
    pub artifact: ArtifactDetail,
}

/// Command in a shell, CLI or webshell: ECS `process` plus `rshoney.command`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CommandExecution {
    /// ECS `process`: command line, arguments, working directory, exit code.
    pub process: Process,
    /// `rshoney.command`: interface and output.
    pub detail: Option<CommandDetail>,
}

/// Outbound attempt from a twin: ECS `destination` (the target), `url`, plus `rshoney.outbound`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct OutboundAttempt {
    /// The target the twin tried to reach.
    pub target: Endpoint,
    /// URL, for HTTP fetches.
    pub url: Option<Url>,
    /// `rshoney.outbound`.
    pub detail: OutboundDetail,
}

/// Alert raised: ECS `rule` plus `rshoney.alert`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AlertRaised {
    /// ECS `rule`.
    pub rule: Option<Rule>,
    /// `rshoney.alert`.
    pub alert: AlertDetail,
}

/// Sensor tunnel or decoy address event: `rshoney.tunnel` plus the sensor's identifier in
/// `rshoney.sensor.id`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TunnelActivity {
    /// Sensor concerned (`sns_…`), when there is one.
    pub sensor_id: Option<String>,
    /// `rshoney.tunnel`.
    pub detail: TunnelDetail,
}

/// The dataset-specific content of an event. One variant per [`Dataset`].
#[derive(Clone, Debug, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum Payload {
    /// `rshoney.connection`.
    Connection(ConnectionEvent),
    /// `rshoney.tls`.
    Tls(TlsHandshake),
    /// `rshoney.http`.
    Http(HttpTransaction),
    /// `rshoney.line`.
    Line(LineCommand),
    /// `rshoney.ssh`.
    Ssh(SshDetail),
    /// `rshoney.rdp`.
    Rdp(RdpDetail),
    /// `rshoney.smb`.
    Smb(SmbDetail),
    /// `rshoney.ike`.
    Ike(IkeDetail),
    /// `rshoney.snmp`.
    Snmp(SnmpDetail),
    /// `rshoney.ldap`.
    Ldap(LdapDetail),
    /// `rshoney.db`.
    Database(DatabaseDetail),
    /// `rshoney.dns`.
    Dns(Dns),
    /// `rshoney.credential`.
    Credential(CredentialAttempt),
    /// `rshoney.command`.
    Command(CommandExecution),
    /// `rshoney.file`.
    File(FileArtifact),
    /// `rshoney.outbound`.
    Outbound(OutboundAttempt),
    /// `rshoney.honeytoken`.
    Honeytoken(HoneytokenDetail),
    /// `rshoney.twin`.
    Twin(TwinDetail),
    /// `rshoney.alert`.
    Alert(AlertRaised),
    /// `rshoney.anomaly`.
    Anomaly(AnomalyDetail),
    /// `rshoney.tunnel`.
    Tunnel(TunnelActivity),
}

impl Payload {
    /// The dataset this payload belongs to.
    pub fn dataset(&self) -> Dataset {
        match self {
            Payload::Connection(_) => Dataset::Connection,
            Payload::Tls(_) => Dataset::Tls,
            Payload::Http(_) => Dataset::Http,
            Payload::Line(_) => Dataset::Line,
            Payload::Ssh(_) => Dataset::Ssh,
            Payload::Rdp(_) => Dataset::Rdp,
            Payload::Smb(_) => Dataset::Smb,
            Payload::Ike(_) => Dataset::Ike,
            Payload::Snmp(_) => Dataset::Snmp,
            Payload::Ldap(_) => Dataset::Ldap,
            Payload::Database(_) => Dataset::Database,
            Payload::Dns(_) => Dataset::Dns,
            Payload::Credential(_) => Dataset::Credential,
            Payload::Command(_) => Dataset::Command,
            Payload::File(_) => Dataset::File,
            Payload::Outbound(_) => Dataset::Outbound,
            Payload::Honeytoken(_) => Dataset::Honeytoken,
            Payload::Twin(_) => Dataset::Twin,
            Payload::Alert(_) => Dataset::Alert,
            Payload::Anomaly(_) => Dataset::Anomaly,
            Payload::Tunnel(_) => Dataset::Tunnel,
        }
    }
}

impl Event {
    /// An event carrying `payload`, with ECS kind, categories, types, outcome and
    /// `network.protocol` derived from it.
    pub fn from_payload(timestamp: Timestamp, payload: Payload) -> Self {
        let mut event = Event::new(timestamp, payload.dataset());
        event.set_payload(payload);
        event
    }

    /// Places `payload` in its sections and updates the ECS classification to match.
    /// Sections of other datasets are left untouched.
    pub fn set_payload(&mut self, payload: Payload) {
        let dataset = payload.dataset();
        if self.event.dataset != dataset {
            let kind = self.event.kind.take();
            let mut meta = crate::event::EventMeta::for_dataset(dataset);
            meta.kind = kind.or(meta.kind);
            meta.extra = std::mem::take(&mut self.event.extra);
            meta.id = self.event.id.take();
            meta.created = self.event.created.take();
            self.event = meta;
        }
        let r = &mut self.rshoney;
        match payload {
            Payload::Connection(c) => {
                let types = match c.detail.phase {
                    Some(ConnectionPhase::Open) => vec![EventType::Connection, EventType::Start],
                    Some(ConnectionPhase::Close) => vec![EventType::Connection, EventType::End],
                    None => vec![EventType::Connection],
                };
                self.event.event_type = Some(types);
                if let Some(b) = c.client_bytes {
                    self.source.get_or_insert_with(Endpoint::default).bytes = Some(b);
                }
                if let Some(b) = c.server_bytes {
                    self.destination.get_or_insert_with(Endpoint::default).bytes = Some(b);
                }
                if c.duration_ns.is_some() {
                    self.event.duration = c.duration_ns;
                }
                r.connection = Some(c.detail);
            }
            Payload::Tls(t) => {
                self.tls = Some(t.tls);
                r.tls = t.detail;
            }
            Payload::Http(h) => {
                self.http = Some(h.http);
                self.url = h.url;
                self.user_agent = h.user_agent;
                r.http = h.detail;
            }
            Payload::Line(l) => {
                if let Some(p) = &l.line.protocol {
                    self.network.get_or_insert_with(Network::default).protocol = Some(p.clone());
                }
                if l.email.is_some() {
                    self.event
                        .category
                        .get_or_insert_with(Vec::new)
                        .push(crate::event::EventCategory::Email);
                }
                self.email = l.email;
                r.line = Some(l.line);
            }
            Payload::Ssh(s) => r.ssh = Some(s),
            Payload::Rdp(x) => r.rdp = Some(x),
            Payload::Smb(x) => r.smb = Some(x),
            Payload::Ike(x) => r.ike = Some(x),
            Payload::Snmp(x) => r.snmp = Some(x),
            Payload::Ldap(x) => r.ldap = Some(x),
            Payload::Database(d) => {
                if let Some(system) = &d.system {
                    self.network.get_or_insert_with(Network::default).protocol =
                        Some(system.clone());
                }
                r.db = Some(d);
            }
            Payload::Dns(d) => self.dns = Some(d),
            Payload::Credential(c) => {
                self.event.outcome = c.credential.result.map(|res| match res {
                    AuthResult::Accepted => EventOutcome::Success,
                    AuthResult::Rejected => EventOutcome::Failure,
                });
                if let Some(service) = &c.credential.service {
                    self.network.get_or_insert_with(Network::default).protocol =
                        Some(service.clone());
                }
                self.user = c.user;
                r.credential = Some(c.credential);
            }
            Payload::Command(c) => {
                self.process = Some(c.process);
                r.command = c.detail;
            }
            Payload::File(f) => {
                self.file = Some(f.file);
                r.artifact = Some(f.artifact);
            }
            Payload::Outbound(o) => {
                let allowed = matches!(
                    o.detail.verdict,
                    Some(OutboundVerdict::Allowed | OutboundVerdict::Fetched)
                );
                self.event.event_type = Some(vec![
                    EventType::Connection,
                    if allowed {
                        EventType::Allowed
                    } else {
                        EventType::Denied
                    },
                ]);
                self.network.get_or_insert_with(Network::default).direction =
                    Some("outbound".to_owned());
                self.destination = Some(o.target);
                self.url = o.url;
                r.outbound = Some(o.detail);
            }
            Payload::Honeytoken(h) => {
                if h.action == Some(HoneytokenAction::Tripped) {
                    self.event.kind = Some(EventKind::Alert);
                }
                r.honeytoken = Some(h);
            }
            Payload::Twin(t) => r.twin = Some(t),
            Payload::Alert(a) => {
                self.rule = a.rule;
                r.alert = Some(a.alert);
            }
            Payload::Anomaly(a) => {
                if let Some(p) = &a.protocol {
                    self.network.get_or_insert_with(Network::default).protocol = Some(p.clone());
                }
                r.anomaly = Some(a);
            }
            Payload::Tunnel(t) => {
                if let Some(action) = t.detail.action {
                    self.event.event_type = Some(action.event_types());
                    if self.event.action.is_none() {
                        self.event.action = Some(action.ecs_action());
                    }
                }
                if let Some(id) = t.sensor_id {
                    r.sensor.get_or_insert_with(SensorBlock::default).id = Some(id);
                }
                r.tunnel = Some(t.detail);
            }
        }
    }

    /// The payload of the event's dataset, or `None` when its primary section is absent.
    pub fn payload(&self) -> Option<Payload> {
        let r = &self.rshoney;
        Some(match self.event.dataset {
            Dataset::Connection => Payload::Connection(ConnectionEvent {
                detail: r.connection.clone()?,
                client_bytes: self.source.as_ref().and_then(|s| s.bytes),
                server_bytes: self.destination.as_ref().and_then(|d| d.bytes),
                duration_ns: self.event.duration,
            }),
            Dataset::Tls => Payload::Tls(TlsHandshake {
                tls: self.tls.clone()?,
                detail: r.tls.clone(),
            }),
            Dataset::Http => Payload::Http(HttpTransaction {
                http: self.http.clone()?,
                url: self.url.clone(),
                user_agent: self.user_agent.clone(),
                detail: r.http.clone(),
            }),
            Dataset::Line => Payload::Line(LineCommand {
                line: r.line.clone()?,
                email: self.email.clone(),
            }),
            Dataset::Ssh => Payload::Ssh(r.ssh.clone()?),
            Dataset::Rdp => Payload::Rdp(r.rdp.clone()?),
            Dataset::Smb => Payload::Smb(r.smb.clone()?),
            Dataset::Ike => Payload::Ike(r.ike.clone()?),
            Dataset::Snmp => Payload::Snmp(r.snmp.clone()?),
            Dataset::Ldap => Payload::Ldap(r.ldap.clone()?),
            Dataset::Database => Payload::Database(r.db.clone()?),
            Dataset::Dns => Payload::Dns(self.dns.clone()?),
            Dataset::Credential => Payload::Credential(CredentialAttempt {
                user: self.user.clone(),
                credential: r.credential.clone()?,
            }),
            Dataset::Command => Payload::Command(CommandExecution {
                process: self.process.clone()?,
                detail: r.command.clone(),
            }),
            Dataset::File => Payload::File(FileArtifact {
                file: self.file.clone()?,
                artifact: r.artifact.clone()?,
            }),
            Dataset::Outbound => Payload::Outbound(OutboundAttempt {
                target: self.destination.clone().unwrap_or_default(),
                url: self.url.clone(),
                detail: r.outbound.clone()?,
            }),
            Dataset::Honeytoken => Payload::Honeytoken(r.honeytoken.clone()?),
            Dataset::Twin => Payload::Twin(r.twin.clone()?),
            Dataset::Alert => Payload::Alert(AlertRaised {
                rule: self.rule.clone(),
                alert: r.alert.clone()?,
            }),
            Dataset::Anomaly => Payload::Anomaly(r.anomaly.clone()?),
            Dataset::Tunnel => Payload::Tunnel(TunnelActivity {
                sensor_id: r.sensor.as_ref().and_then(|s| s.id.clone()),
                detail: r.tunnel.clone()?,
            }),
        })
    }
}
