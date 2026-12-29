//! What a twin does on the network, as evidence (docs/07 §2.2).
//!
//! The fake internet answers the twins and reports to [`Outbound`], which writes each report
//! as an event of the node and each object into a recording:
//!
//! | The fake internet saw | Event |
//! |---|---|
//! | an attempt and its answer, DNS, mail, a banner, a raw stream | `rshoney.outbound` |
//! | an HTTP request, a payload fetch | `rshoney.outbound` with `url`, `http` |
//! | a TLS client hello | `rshoney.tls` with its fingerprints |
//! | a password or key presented to a sink | `rshoney.credential` |
//! | broken protocol, a limit, a failed store | `rshoney.anomaly` |
//! | a fetched payload, a message, a request body, a stream | `rshoney.file` |
//!
//! Every one of them carries `rshoney.outbound.twin_id` and `attribution`, which says whom
//! the traffic is named for: `session` (with `rshoney.session.id`), `actor` (several open
//! sessions of one actor share the twin, listed in `sessions`), `after_session` (no open
//! session holds it: `last_session_id`) or `unattributed` (the connection had no tag when it
//! was accepted: nobody is named, whoever holds its address since). The
//! events of outbound traffic have the twin as `source` (`source.address`: no `source.ip`,
//! which the publishing stage would take for one of the node's own) and the client of the
//! sessions in `related.ip`.
//!
//! Nothing here blocks the fake internet: it hands its report to a bounded queue, and what
//! is over a bound is counted and said ([`OutboundLimits`]).

mod bounds;
mod limits;
mod map;
mod record;
mod registry;

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use rsh_base::{BoxFuture, ConnInfo, Env, Transport};
use rsh_core::event::{
    AnomalyDetail, ArtifactDetail, ArtifactOrigin, Email, EmailAddresses, Endpoint, Event, File,
    FileArtifact, Hashes, Network, Payload, Related, SessionBlock,
};
use rsh_core::ports::EventSink;
use rsh_core::{ExposureClass, Timestamp};
use rsh_fakenet::{
    Artifact, ArtifactError, ArtifactKind, ArtifactSink, EventContext, FakeNetEvent,
    FakeNetObserver, SinkAddressing,
};
use rsh_recorder::{BodyRole, Recorder};
use rsh_twin::{TwinEvent, TwinEventRecord, TwinObserver};
use serde_json::{Map, Value, json};
use tokio::sync::{mpsc, oneshot};

use crate::events::{DecoyStamp, Emitter, anomaly_payload, event_id};
use crate::metrics::Metrics;
use crate::shared::auth::HoneyAuth;
use crate::shared::text::{cap, capped};

use self::bounds::{Bounds, Item, Summary};
use self::map::{Draft, Sinks, Slot};
use self::record::{Object, Recordings, Stored};
use self::registry::{Naming, Registry, Session, Who};

pub use limits::OutboundLimits;
pub use registry::SessionIdentity;

/// How often windows are closed and late recordings looked at.
const TICK: Duration = Duration::from_millis(200);
/// The node's own probe connections remembered.
const PROBES: usize = 16;
/// How long a probe connection is left out.
const PROBE_KEPT: Duration = Duration::from_secs(300);
/// Decoy password policies remembered, for traffic nobody is named for.
const AUTHS: usize = 4_096;
/// Sessions and addresses listed in one event.
const LISTED: usize = 64;

/// The parts of the node the events and objects go to.
pub struct Binding {
    /// Where events are published (the pipeline's sink).
    pub sink: Arc<dyn EventSink>,
    /// The node's recorder.
    pub recorder: Arc<Recorder>,
    /// The node's name.
    pub node: String,
    /// The node's counters.
    pub metrics: Arc<Metrics>,
}

/// What the sink services and the worker both read.
#[derive(Default)]
struct Shared {
    registry: Mutex<Registry>,
    auths: Mutex<Vec<Arc<HoneyAuth>>>,
    sinks: RwLock<Sinks>,
    bounds: Mutex<Bounds>,
}

/// The worker's end.
pub(crate) struct Bound {
    sink: Arc<dyn EventSink>,
    recorder: Arc<Recorder>,
    env: Arc<dyn Env>,
    node: String,
    metrics: Arc<Metrics>,
    limits: OutboundLimits,
    shared: Arc<Shared>,
}

enum Job {
    Event {
        who: Who,
        event: Box<FakeNetEvent>,
        weight: u64,
    },
    Object {
        who: Who,
        artifact: Box<Artifact>,
        weight: u64,
    },
    Summary(Box<Summary>),
    Stop(oneshot::Sender<()>),
}

/// How much waits in the queue.
#[derive(Default)]
struct Queued {
    entries: AtomicUsize,
    bytes: AtomicU64,
}

/// The record of what the node's twins do on the network: the fake internet's observer and
/// object store, told by the twin manager which sessions hold which twin and by the session
/// pipeline who they are.
pub struct Outbound {
    env: Arc<dyn Env>,
    shared: Arc<Shared>,
    limits: RwLock<OutboundLimits>,
    queue: mpsc::UnboundedSender<Job>,
    inbox: Mutex<Option<mpsc::UnboundedReceiver<Job>>>,
    queued: Arc<Queued>,
    probes: Mutex<VecDeque<(SocketAddr, Duration)>>,
    metrics: OnceLock<Arc<Metrics>>,
    worker: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl std::fmt::Debug for Outbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Outbound").finish_non_exhaustive()
    }
}

/// A registered session; it is over when this is dropped.
#[must_use]
pub struct SessionGuard {
    outbound: Arc<Outbound>,
    session: String,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.outbound.shared.registry.lock().close(&self.session);
    }
}

/// A session holding a twin; it lets go when this is dropped.
#[must_use]
pub struct Attachment {
    outbound: Arc<Outbound>,
    twin: String,
    session: String,
}

impl Drop for Attachment {
    fn drop(&mut self) {
        self.outbound
            .shared
            .registry
            .lock()
            .detach(&self.twin, &self.session);
    }
}

impl Outbound {
    /// A record with nowhere to write yet: what it is told waits in the queue until
    /// [`Self::bind`].
    pub fn new(env: Arc<dyn Env>) -> Arc<Self> {
        let (queue, inbox) = mpsc::unbounded_channel();
        Arc::new(Self {
            env,
            shared: Arc::default(),
            limits: RwLock::new(OutboundLimits::default()),
            queue,
            inbox: Mutex::new(Some(inbox)),
            queued: Arc::default(),
            probes: Mutex::default(),
            metrics: OnceLock::new(),
            worker: Mutex::new(None),
        })
    }

    /// The sinkhole's addresses, which are never a `destination.ip`.
    pub(crate) fn set_sinks(&self, sink: SinkAddressing) {
        *self.shared.sinks.write() = Sinks::new(sink);
    }

    /// Writes into the node from now on, within `limits`. Only the first call counts.
    pub fn bind(&self, limits: OutboundLimits, to: Binding) {
        let Some(inbox) = self.inbox.lock().take() else {
            return;
        };
        *self.limits.write() = limits.clone();
        let _ = self.metrics.set(to.metrics.clone());
        let bound = Bound {
            sink: to.sink,
            recorder: to.recorder,
            env: self.env.clone(),
            node: to.node,
            metrics: to.metrics,
            limits,
            shared: self.shared.clone(),
        };
        let queued = self.queued.clone();
        *self.worker.lock() = Some(tokio::spawn(run(bound, inbox, queued)));
    }

    /// Registers the session `identity` describes until the guard is dropped.
    pub fn session(self: &Arc<Self>, identity: SessionIdentity) -> SessionGuard {
        let id = identity.conn.session_id.clone();
        {
            let mut auths = self.shared.auths.lock();
            if identity.auth.has_secrets()
                && auths.len() < AUTHS
                && !auths.iter().any(|a| Arc::ptr_eq(a, &identity.auth))
            {
                auths.push(identity.auth.clone());
            }
        }
        self.shared
            .registry
            .lock()
            .open(Arc::new(Session::new(identity)));
        SessionGuard {
            outbound: self.clone(),
            session: id,
        }
    }

    /// Session `session_id` of `decoy_id` holds twin `twin_id` until the attachment is
    /// dropped. Every session that shares a twin attaches. Traffic is named for the twin
    /// that the tag of its connection says ([`SessionTag::twin_id`]).
    ///
    /// [`SessionTag::twin_id`]: rsh_fakenet::SessionTag::twin_id
    pub fn attach(self: &Arc<Self>, twin_id: &str, decoy_id: &str, session_id: &str) -> Attachment {
        let known = self
            .shared
            .registry
            .lock()
            .attach(twin_id, decoy_id, session_id);
        if !known {
            tracing::warn!(twin = %twin_id, "too many twins: its traffic will not be named");
        }
        Attachment {
            outbound: self.clone(),
            twin: twin_id.to_owned(),
            session: session_id.to_owned(),
        }
    }

    /// Leaves out what comes from `addr`: a connection the node made itself to probe the fake
    /// internet, over TCP. A datagram from the same address and port is a twin's.
    pub(crate) fn ignore(&self, addr: SocketAddr) {
        let mut probes = self.probes.lock();
        while probes.len() >= PROBES {
            probes.pop_front();
        }
        probes.push_back((addr, self.env.monotonic()));
    }

    fn is_probe(&self, client: SocketAddr, transport: Transport) -> bool {
        if transport != Transport::Tcp {
            return false;
        }
        let now = self.env.monotonic();
        self.probes.lock().iter().any(|(a, at)| {
            a.port() == client.port()
                && a.ip().to_canonical() == client.ip().to_canonical()
                && now.saturating_sub(*at) < PROBE_KEPT
        })
    }

    /// Takes a place in the queue for `weight` bytes.
    fn reserve(&self, weight: u64) -> bool {
        let limits = self.limits.read();
        let entries = self.queued.entries.fetch_add(1, Ordering::AcqRel);
        let bytes = self.queued.bytes.fetch_add(weight, Ordering::AcqRel);
        if entries >= limits.queue_entries || bytes.saturating_add(weight) > limits.queue_bytes {
            self.queued.entries.fetch_sub(1, Ordering::AcqRel);
            self.queued.bytes.fetch_sub(weight, Ordering::AcqRel);
            return false;
        }
        true
    }

    fn count(&self, counter: impl Fn(&Metrics) -> &AtomicU64) {
        if let Some(m) = self.metrics.get() {
            Metrics::inc(counter(m));
        }
    }

    fn summarise(&self, summary: Option<Summary>) {
        if let Some(s) = summary {
            let _ = self.queue.send(Job::Summary(Box::new(s)));
        }
    }

    /// Writes what is queued and what windows left out, seals the late recordings, and
    /// stops.
    pub(crate) async fn shutdown(&self) {
        let worker = self.worker.lock().take();
        let Some(worker) = worker else {
            return;
        };
        let drain = Duration::from_millis(self.limits.read().drain_ms);
        let (done, finished) = oneshot::channel();
        if self.queue.send(Job::Stop(done)).is_ok()
            && tokio::time::timeout(drain, finished).await.is_err()
        {
            tracing::warn!("twin traffic was not all written at shutdown");
        }
        worker.abort();
    }
}

impl FakeNetObserver for Outbound {
    fn on_event(&self, event: FakeNetEvent) {
        let ctx = event.ctx();
        if self.is_probe(ctx.client, ctx.transport) {
            return;
        }
        let who = self.shared.registry.lock().resolve(ctx.session.as_ref());
        let scope = who
            .twin_id
            .clone()
            .unwrap_or_else(|| ctx.client.ip().to_canonical().to_string());
        let destination = map::destination_key(&event);
        let (bytes_out, bytes_in) = map::traffic(&event);
        let item = Item {
            credential: matches!(event, FakeNetEvent::Credential { .. }),
            destination: &destination,
            bytes_out,
            bytes_in,
        };
        let limits = self.limits.read().clone();
        let now = self.env.monotonic();
        let (write, summary) = self
            .shared
            .bounds
            .lock()
            .admit(&limits, now, &scope, &who, item);
        self.summarise(summary);
        if !write {
            self.count(|m| &m.twin_events_summarised);
            return;
        }
        let weight = map::weight(&event);
        if !self.reserve(weight) {
            let summary = self.shared.bounds.lock().lost(&limits, now, &scope, &who);
            self.summarise(summary);
            self.count(|m| &m.twin_events_lost);
            return;
        }
        let _ = self.queue.send(Job::Event {
            who,
            event: Box::new(event),
            weight,
        });
    }
}

impl ArtifactSink for Outbound {
    fn store(&self, artifact: Artifact) -> BoxFuture<'_, Result<(), ArtifactError>> {
        // A probe says nothing and so leaves no object; this is for a stray one.
        let result = if self.is_probe(artifact.client, Transport::Tcp) {
            Ok(())
        } else {
            let who = self
                .shared
                .registry
                .lock()
                .resolve(artifact.session.as_ref());
            let weight = u64::try_from(artifact.bytes.len())
                .unwrap_or(u64::MAX)
                .saturating_add(512);
            if self.reserve(weight) {
                let _ = self.queue.send(Job::Object {
                    who,
                    artifact: Box::new(artifact),
                    weight,
                });
                Ok(())
            } else {
                // The fake internet reports this as an anomaly of the connection.
                self.count(|m| &m.twin_objects_lost);
                Err(ArtifactError("the queue of twin objects is full".into()))
            }
        };
        Box::pin(async move { result })
    }
}

impl TwinObserver for Outbound {
    fn on_event(&self, record: &TwinEventRecord) {
        tracing::debug!(event = ?record.event, "twin pool event");
        if let TwinEvent::TwinDestroyed { twin_id, .. } = &record.event {
            self.shared.registry.lock().destroyed(&twin_id.to_string());
        }
    }
}

async fn run(bound: Bound, mut inbox: mpsc::UnboundedReceiver<Job>, queued: Arc<Queued>) {
    let mut recordings = Recordings::default();
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            job = inbox.recv() => match job {
                None => break,
                Some(Job::Stop(done)) => {
                    while let Ok(job) = inbox.try_recv() {
                        bound.work(job, &mut recordings, &queued).await;
                    }
                    bound.flush(&mut recordings, true).await;
                    let _ = done.send(());
                    break;
                }
                Some(job) => bound.work(job, &mut recordings, &queued).await,
            },
            _ = tick.tick() => bound.flush(&mut recordings, false).await,
        }
    }
}

/// `related.ip`, without repeats.
fn relate(event: &mut Event, ips: impl IntoIterator<Item = String>) {
    let related = event.related.get_or_insert_with(Related::default);
    let list = related.ip.get_or_insert_with(Vec::new);
    for ip in ips {
        if list.len() < LISTED && !list.contains(&ip) {
            list.push(ip);
        }
    }
}

/// The twin as `source` and what it tried to reach as `destination`.
fn outbound_ends(event: &mut Event, ctx: &EventContext, target: Endpoint) {
    let twin = ctx.client.ip().to_canonical();
    event.source = Some(Endpoint {
        address: Some(twin.to_string()),
        port: Some(ctx.client.port()),
        ..Endpoint::default()
    });
    let destination = target.address.clone();
    event.destination = Some(target);
    let network = event.network.get_or_insert_with(Network::default);
    network.direction = Some("outbound".into());
    network.transport = Some(map::transport(ctx.transport).into());
    network.network_type = Some(if twin.is_ipv4() { "ipv4" } else { "ipv6" }.into());
    relate(event, std::iter::once(twin.to_string()).chain(destination));
}

fn extension(name: &str) -> Option<String> {
    let (_, e) = name.rsplit_once('.')?;
    (!e.is_empty() && e.len() <= 16 && e.bytes().all(|b| b.is_ascii_alphanumeric()))
        .then(|| e.to_ascii_lowercase())
}

impl Bound {
    async fn work(&self, job: Job, recordings: &mut Recordings, queued: &Queued) {
        let done = |weight: u64| {
            queued.entries.fetch_sub(1, Ordering::AcqRel);
            queued.bytes.fetch_sub(weight, Ordering::AcqRel);
        };
        match job {
            Job::Event { who, event, weight } => {
                self.event(who, *event, recordings).await;
                done(weight);
            }
            Job::Object {
                who,
                artifact,
                weight,
            } => {
                self.object(who, *artifact, recordings).await;
                done(weight);
            }
            Job::Summary(s) => self.summary(*s).await,
            Job::Stop(done) => {
                let _ = done.send(());
            }
        }
    }

    async fn flush(&self, recordings: &mut Recordings, all: bool) {
        let summaries = self
            .shared
            .bounds
            .lock()
            .expire(&self.limits, self.env.monotonic(), all);
        for s in summaries {
            self.summary(s).await;
        }
        recordings.seal(self, all).await;
    }

    pub(crate) fn is_open(&self, session_id: &str) -> bool {
        self.shared.registry.lock().is_open(session_id)
    }

    pub(crate) fn holds_password(&self, who: &Who, bytes: &[u8]) -> bool {
        match who.identity() {
            Some(i) => i.auth.contains_password(bytes),
            None => self
                .shared
                .auths
                .lock()
                .iter()
                .any(|a| a.contains_password(bytes)),
        }
    }

    /// An event of `who`'s, with its annotations, and the emitter to publish it with. `at`
    /// is when the fake internet saw it.
    pub(crate) fn build(&self, who: &Who, payload: Payload, at: Option<u64>) -> (Emitter, Event) {
        let identity = who.identity();
        let conn = match identity {
            // The client's TLS to the decoy says nothing of the twin's traffic.
            Some(i) => ConnInfo {
                tls: None,
                ..i.conn.clone()
            },
            None => ConnInfo {
                peer: SocketAddr::from(([0, 0, 0, 0], 0)),
                local: SocketAddr::from(([0, 0, 0, 0], 0)),
                transport: Transport::Tcp,
                decoy_id: String::new(),
                session_id: String::new(),
                tls: None,
            },
        };
        let stamp = identity.map_or_else(
            || DecoyStamp {
                decoy_id: String::new(),
                persona: String::new(),
                profile: None,
                exposure: ExposureClass::Internal,
            },
            |i| i.stamp.clone(),
        );
        let mut emitter = Emitter::new(
            self.sink.clone(),
            self.env.clone(),
            self.node.clone(),
            stamp,
            conn,
            identity.and_then(|i| i.actor.clone()),
            self.metrics.clone(),
        );
        let mut event = match identity {
            Some(i) => {
                emitter = emitter.with_redactor(i.auth.clone());
                emitter.event(payload)
            }
            None => {
                let mut e = Event::from_payload(Timestamp::now(self.env.as_ref()), payload);
                e.event.id = Some(event_id(self.env.as_ref()));
                if let Some(s) = &who.session {
                    e.decoy_mut().id = Some(s.decoy_id.clone());
                }
                e
            }
        };
        if let Some(ms) = at
            && let Ok(ms) = i64::try_from(ms)
            && let Some(t) = Timestamp::from_unix_millis(ms)
        {
            event.timestamp = t;
        }
        // Only a session that alone held the twin is the present one.
        event.rshoney.session = match (who.naming, &who.session) {
            (Naming::Session, Some(s)) => Some(SessionBlock {
                id: Some(s.id.clone()),
                ..SessionBlock::default()
            }),
            _ => None,
        };
        (emitter, event)
    }

    /// `rshoney.outbound`: the twin and whom its traffic is named for.
    pub(crate) fn mark(
        &self,
        event: &mut Event,
        who: &Who,
        connection: Option<u64>,
        extra: Map<String, Value>,
    ) {
        relate(event, who.peers.iter().map(ToString::to_string));
        let o = event.rshoney.outbound.get_or_insert_with(Default::default);
        o.twin_id.clone_from(&who.twin_id);
        o.extra.extend(extra);
        o.extra
            .insert("attribution".into(), who.naming.as_str().into());
        o.extra.insert("farm_node".into(), self.node.clone().into());
        if !who.sessions.is_empty() {
            let listed: Vec<&String> = who.sessions.iter().take(LISTED).collect();
            o.extra.insert("sessions".into(), json!(listed));
        }
        if who.naming == Naming::AfterSession
            && let Some(s) = &who.session
        {
            o.extra
                .insert("last_session_id".into(), s.id.clone().into());
        }
        if let Some(c) = connection {
            o.extra.insert("connection".into(), c.into());
        }
    }

    /// Publishes `event`, without any persona password.
    pub(crate) async fn publish(&self, emitter: &Emitter, mut event: Event, who: &Who) {
        // The emitter of a named session redacts; traffic nobody is named for is redacted
        // with every decoy's passwords.
        if who.identity().is_none() {
            let auths = self.shared.auths.lock().clone();
            let cleaned = serde_json::to_value(&event).ok().and_then(|mut v| {
                let changed = auths.iter().fold(false, |c, a| a.redact_json(&mut v) | c);
                if changed {
                    Metrics::inc(&self.metrics.events_redacted);
                    serde_json::from_value::<Event>(v).ok()
                } else {
                    Some(event.clone())
                }
            });
            let Some(e) = cleaned else {
                Metrics::inc(&self.metrics.events_redaction_failed);
                return;
            };
            event = e;
        }
        Metrics::inc(&self.metrics.twin_events);
        emitter.emit(event).await;
    }

    /// An anomaly of the record itself: something could not be kept.
    pub(crate) async fn failed(&self, who: &Who, detail: &str) {
        Metrics::inc(&self.metrics.twin_objects_lost);
        self.say(who, "artifact_store_failed", detail).await;
    }

    async fn say(&self, who: &Who, code: &str, detail: &str) {
        let (emitter, mut event) = self.build(who, anomaly_payload("fakenet", code, detail), None);
        event.event.action = Some("twin-anomaly".into());
        self.mark(&mut event, who, None, Map::new());
        self.publish(&emitter, event, who).await;
    }

    async fn event(&self, who: Who, seen: FakeNetEvent, recordings: &mut Recordings) {
        let ctx = seen.ctx().clone();
        let sinks = self.shared.sinks.read().clone();
        let auth = who.identity().map(|i| i.auth.clone());
        let draft = map::draft(seen, &sinks, auth.as_deref());
        let Draft {
            payload,
            action,
            reason,
            dns,
            http,
            url,
            user_agent,
            email,
            request_headers,
            protocol,
            target,
            mut extra,
            attach,
        } = draft;
        let (emitter, mut event) = self.build(&who, payload, Some(ctx.time_unix_ms));
        event.event.action = Some(action);
        event.event.reason = reason;
        if dns.is_some() {
            event.dns = dns;
        }
        if http.is_some() {
            event.http = http;
        }
        if url.is_some() {
            event.url = url;
        }
        if user_agent.is_some() {
            event.user_agent = user_agent;
        }
        if email.is_some() {
            event.email = email;
        }
        if request_headers.is_some() {
            event.rshoney.http = request_headers;
        }
        let target = target.unwrap_or_else(|| map::destination(&ctx, &sinks));
        outbound_ends(&mut event, &ctx, target);
        event.network.get_or_insert_with(Network::default).protocol = Some(protocol.into());
        if let Some(a) = attach {
            let role = match a.slot {
                Slot::ClientHello => BodyRole::Other,
                Slot::RequestHead => BodyRole::Request,
            };
            let object = Object {
                role,
                label: a.label,
                bytes: &a.bytes,
                client: ctx.client,
            };
            let reference = match recordings.store(self, &who, object).await {
                Stored::Kept {
                    object,
                    credential,
                    recording,
                } => {
                    Metrics::inc(&self.metrics.twin_objects_stored);
                    if credential {
                        extra.insert("access".into(), "credential".into());
                    }
                    extra.insert("recording".into(), recording.into());
                    Some(object)
                }
                Stored::Again { object } => Some(object),
                Stored::Full { recording } => {
                    self.full(&who, recordings, &recording).await;
                    None
                }
                Stored::Failed(e) => {
                    self.failed(&who, &format!("{}: {e}", a.label)).await;
                    None
                }
            };
            match (a.slot, reference) {
                (Slot::ClientHello, Some(r)) => {
                    event
                        .rshoney
                        .tls
                        .get_or_insert_with(Default::default)
                        .client_hello = Some(r);
                }
                (Slot::RequestHead, Some(r)) => {
                    if let Ok(v) = serde_json::to_value(r) {
                        extra.insert("request_head".into(), v);
                    }
                }
                (_, None) => {}
            }
        }
        self.mark(&mut event, &who, Some(ctx.conn_id), extra);
        self.publish(&emitter, event, &who).await;
    }

    /// Says once that a recording takes no more.
    async fn full(&self, who: &Who, recordings: &mut Recordings, recording: &str) {
        Metrics::inc(&self.metrics.twin_objects_lost);
        if recordings.say_full(recording) {
            self.say(
                who,
                "artifact_limit",
                "the recording of this twin traffic takes no more objects",
            )
            .await;
        }
    }

    async fn object(&self, who: Who, artifact: Artifact, recordings: &mut Recordings) {
        let Artifact {
            sha256,
            bytes,
            kind,
            client,
            ..
        } = artifact;
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let mut names = Vec::new();
        let mut source_url = None;
        let mut mime_type = None;
        let mut email = None;
        let mut extra = Map::new();
        let (origin, via, role, label) = match kind {
            ArtifactKind::FetchedPayload {
                url,
                final_url,
                status,
                content_type,
            } => {
                let split = map::url_of(&final_url, 0);
                names.extend(
                    split
                        .path
                        .as_deref()
                        .and_then(|p| p.rsplit('/').next())
                        .filter(|n| !n.is_empty())
                        .map(capped),
                );
                source_url = Some(capped(&url));
                mime_type = content_type.as_deref().map(|t| cap(t, 256));
                extra.insert("final_url".into(), capped(&final_url).into());
                extra.insert("status".into(), status.into());
                (
                    ArtifactOrigin::Fetch,
                    split.scheme.unwrap_or_else(|| "http".into()),
                    BodyRole::Fetched,
                    "twin-fetched",
                )
            }
            ArtifactKind::MailMessage { mail_from, rcpt_to } => {
                email = Some(Email {
                    from: Some(EmailAddresses {
                        address: Some(vec![capped(&mail_from)]),
                        ..EmailAddresses::default()
                    }),
                    to: Some(EmailAddresses {
                        address: Some(rcpt_to.iter().take(LISTED).map(|r| capped(r)).collect()),
                        ..EmailAddresses::default()
                    }),
                    ..Email::default()
                });
                (
                    ArtifactOrigin::Upload,
                    "smtp".into(),
                    BodyRole::Upload,
                    "twin-mail",
                )
            }
            ArtifactKind::HttpRequestBody { method, url } => {
                extra.insert("method".into(), cap(&method, 64).into());
                extra.insert("request_url".into(), capped(&url).into());
                (
                    ArtifactOrigin::Upload,
                    "http".into(),
                    BodyRole::Request,
                    "twin-http-body",
                )
            }
            ArtifactKind::StreamCapture { protocol } => (
                ArtifactOrigin::Upload,
                cap(&protocol, 64),
                BodyRole::Other,
                "twin-stream",
            ),
        };
        let object = Object {
            role,
            label,
            bytes: &bytes,
            client,
        };
        let (object, credential, recording) = match recordings.store(self, &who, object).await {
            Stored::Kept {
                object,
                credential,
                recording,
            } => (object, credential, recording),
            // The fetch or the request that made it has its own event.
            Stored::Again { .. } => return,
            Stored::Full { recording } => return self.full(&who, recordings, &recording).await,
            Stored::Failed(e) => {
                return self
                    .failed(&who, &format!("{label} of {size} bytes ({sha256}): {e}"))
                    .await;
            }
        };
        Metrics::inc(&self.metrics.twin_objects_stored);
        let name = names.first().cloned();
        let file = File {
            extension: name.as_deref().and_then(extension),
            name,
            size: Some(size),
            mime_type,
            hash: Some(Hashes {
                sha256: object.sha256.clone(),
                ..Hashes::default()
            }),
            ..File::default()
        };
        let url = source_url.as_deref().map(|u| map::url_of(u, 0));
        let mut detail = ArtifactDetail {
            origin: Some(origin),
            names: (!names.is_empty()).then_some(names),
            source_url,
            via: Some(via.clone()),
            object: Some(object),
            ..ArtifactDetail::default()
        };
        if credential {
            detail.extra.insert("access".into(), "credential".into());
        }
        let (emitter, mut event) = self.build(
            &who,
            Payload::File(FileArtifact {
                file,
                artifact: detail,
            }),
            None,
        );
        event.event.action = Some("twin-file".into());
        event.email = email;
        event.url = url.map(|mut u| {
            u.port = None;
            u
        });
        extra.insert("recording".into(), recording.into());
        event.network.get_or_insert_with(Network::default).protocol = Some(via);
        self.mark(&mut event, &who, None, extra);
        self.publish(&emitter, event, &who).await;
    }

    async fn summary(&self, s: Summary) {
        let tally = |t: &bounds::Tally| json!({"events": t.events, "bytes_out": t.bytes_out, "bytes_in": t.bytes_in});
        let destinations: Vec<Value> = s
            .destinations
            .iter()
            .map(|(d, t)| {
                let mut v = tally(t);
                if let Some(o) = v.as_object_mut() {
                    o.insert("destination".into(), d.clone().into());
                }
                v
            })
            .collect();
        let mut a = AnomalyDetail {
            protocol: Some("fakenet".into()),
            code: Some("twin_traffic_summarised".into()),
            detail: Some(format!(
                "{} events of a twin counted and {} lost in {} ms",
                s.suppressed, s.lost, s.window_ms
            )),
            ..AnomalyDetail::default()
        };
        a.extra.insert(
            "aggregate".into(),
            json!({
                "window_ms": s.window_ms,
                "suppressed": s.suppressed,
                "lost": s.lost,
                "destinations": destinations,
                "other": tally(&s.other),
            }),
        );
        let (emitter, mut event) = self.build(&s.who, Payload::Anomaly(a), None);
        event.event.action = Some("twin-aggregate".into());
        event.network.get_or_insert_with(Network::default).direction = Some("outbound".into());
        event.source = None;
        event.destination = None;
        self.mark(&mut event, &s.who, None, Map::new());
        self.publish(&emitter, event, &s.who).await;
    }
}

#[cfg(test)]
mod tests {
    use rsh_base::TestEnv;

    use super::*;

    #[test]
    fn only_the_probes_own_connection_is_left_out() {
        let outbound = Outbound::new(Arc::new(TestEnv::new(1_772_366_400, 1)));
        let probe: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        outbound.ignore(probe);
        assert!(outbound.is_probe(probe, Transport::Tcp));
        // A twin's datagram from the same port, which TCP and UDP number apart.
        assert!(!outbound.is_probe(probe, Transport::Udp));
    }
}
