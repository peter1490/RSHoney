//! Telemetry of the shell services.
//!
//! The engines report synchronously (SSH and Telnet handlers, the command line's observer,
//! the filesystem's write capture) and must never block. Each report becomes a [`Note`] on a
//! bounded queue; one [`Pump`] per session turns the notes into typed rsh-core events
//! (credential, command, file, honeytoken, outbound, anomaly, `ssh`, `line`) and has the
//! bodies that go with them (file content, command output, the client's key-exchange
//! proposal, forwarded data) stored with the session recorder, by a task of their own
//! (`bodies`): a slow store holds up no note. A full queue drops the note and counts it; the
//! count is reported as an anomaly when the session ends.

mod bodies;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rsh_base::{AuthDecision, BoxFuture, CapturedCredential, CapturedSecret};
use rsh_clishell::event::ParsedLine;
use rsh_clishell::{EventRecord, ResponseSource as ShellSource, ShellEvent};
use rsh_core::event::{
    AnomalyDetail, ArtifactDetail, ArtifactOrigin, CommandDetail, CommandExecution,
    CredentialAttempt, Endpoint, FileArtifact, Hashes, HoneytokenAction, HoneytokenDetail,
    HoneytokenKind, LineCommand, LineDetail, ObjectRef, OutboundAttempt, OutboundDetail,
    OutboundVerdict, Payload, Process, SshChannel, SshDetail, SshExec, SshKexInit, SshNegotiated,
    Url,
};
use rsh_core::ids::{ArtifactId, HoneytokenId};
use rsh_proto_ssh::{FileEvent, FileProtocol, SshEvent};
use rsh_proto_telnet::{Stage, TelnetEvent, TelnetEventKind, TelnetSummary};
use rsh_recorder::{BodyMeta, BodyRole};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use self::bodies::{Bodies, Bounds, Place};
use super::descriptor::CaptureSpec;
use crate::events::{Basis, annotate_response};
use crate::services::SessionCtx;
use crate::shared::access;
use crate::shared::auth::HoneyAuth;
use crate::shared::honeytokens::{NodeHoneytokens, TokenRef};
use crate::shared::mail::PasswordScan;

/// Longest text copied into an event field.
const MAX_FIELD: usize = 4096;

/// One report from an engine.
#[derive(Debug)]
pub enum Note {
    /// SSH engine event.
    Ssh(Box<SshEvent>),
    /// SSH file-transfer event (SFTP, SCP served by the engine).
    SshFile(Box<FileEvent>),
    /// Telnet engine event.
    Telnet(Box<TelnetEvent>),
    /// The Telnet connection's summary (client fingerprint material).
    TelnetSummary(Box<TelnetSummary>),
    /// What was typed on a `shell` channel whose command line did not end by itself.
    TypedAhead {
        /// The channel.
        channel: u32,
        /// What was typed on it (the last of it, when there was too much to keep).
        data: Vec<u8>,
        /// What its command line took of that.
        took: Taken,
    },
    /// Command-line event of shell session `channel`.
    Shell {
        /// Which command-line session of the connection (SSH channel; 0 for Telnet).
        channel: u32,
        /// The event.
        record: Box<EventRecord>,
    },
    /// A file's content after a write in the actor's filesystem.
    Written {
        /// Absolute virtual path.
        path: String,
        /// Content (at most the capture limit).
        data: Vec<u8>,
        /// Content beyond the capture limit was not kept.
        truncated: bool,
    },
    /// What the command of an `exec` channel read of its standard input.
    ExecInput {
        /// Channel.
        channel: u32,
        /// Its first bytes.
        data: Vec<u8>,
        /// Bytes read in all.
        bytes: u64,
    },
    /// SSH channel data that no program was given, over the whole connection.
    RefusedData {
        /// Channel it was sent to (`None`: several, past those told apart).
        channel: Option<u32>,
        /// Its first bytes.
        data: Vec<u8>,
        /// Bytes in all.
        bytes: u64,
        /// Messages they came in.
        messages: u64,
    },
    /// The command of session `channel` is complete (exit code when known).
    Flush {
        /// Command-line session.
        channel: u32,
        /// Exit code (exec requests).
        exit_code: Option<i64>,
    },
    /// More of the detail of the command pending on `channel`: one run on a twin.
    CommandExtra {
        /// The channel.
        channel: u32,
        /// Keys added to the command's detail.
        extra: Box<Map<String, Value>>,
    },
    /// A secret typed on a twin's channel: at a prompt that showed nothing, or one that asked
    /// for a password.
    TwinSecret {
        /// The channel.
        channel: u32,
        /// The prompt, or the command that reads it; empty when nothing stood before the
        /// cursor.
        context: String,
        /// The command line that was running, as far as known.
        command: Option<String>,
        /// What was typed.
        credential: Box<CapturedCredential>,
    },
    /// What was typed on a `shell` channel carried to a twin.
    TwinTyped {
        /// The channel.
        channel: u32,
        /// The last of it.
        data: Vec<u8>,
        /// Bytes typed in all.
        bytes: u64,
    },
    /// A ready event (the TLS event of a `START_TLS` handshake), emitted in order.
    Event(Box<rsh_core::event::Event>),
    /// A service-level anomaly.
    Anomaly {
        /// Protocol or component.
        protocol: &'static str,
        /// Stable code.
        code: String,
        /// Detail.
        detail: String,
    },
    /// End of the session's telemetry.
    Close,
}

/// The sending side, shared by every reporter of a session.
#[derive(Clone, Debug)]
pub struct Telemetry {
    tx: mpsc::Sender<Note>,
    dropped: Arc<AtomicU64>,
    queued: Arc<AtomicU64>,
    max_queued: u64,
}

impl Telemetry {
    /// A queue of `capacity` notes holding at most `max_queued` bytes of file content, and
    /// its receiving end.
    pub fn new(capacity: usize, max_queued: u64) -> (Self, mpsc::Receiver<Note>) {
        let (tx, rx) = mpsc::channel(capacity.max(16));
        (
            Self {
                tx,
                dropped: Arc::new(AtomicU64::new(0)),
                queued: Arc::new(AtomicU64::new(0)),
                max_queued,
            },
            rx,
        )
    }

    /// Queues a file's content, within the queued-bytes bound.
    pub fn send_written(&self, path: String, data: Vec<u8>, truncated: bool) {
        let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let reserved = self
            .queued
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |q| {
                q.checked_add(len).filter(|n| *n <= self.max_queued)
            })
            .is_ok();
        if !reserved {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let note = Note::Written {
            path,
            data,
            truncated,
        };
        if self.tx.try_send(note).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            self.release(len);
        }
    }

    fn release(&self, len: u64) {
        let _ = self
            .queued
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |q| {
                Some(q.saturating_sub(len))
            });
    }

    /// Queues `note`; never blocks (a full queue drops it and counts it).
    pub fn send(&self, note: Note) {
        if self.tx.try_send(note).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Queues `note`, waiting for room.
    pub async fn deliver(&self, note: Note) {
        let _ = self.tx.send(note).await;
    }

    /// Notes dropped so far.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Ends the session's telemetry (waits for room in the queue).
    pub async fn close(&self) {
        self.deliver(Note::Close).await;
    }
}

impl crate::shared::pump::EventPush for Telemetry {
    fn push_event(&self, event: rsh_core::event::Event) -> BoxFuture<'_, ()> {
        self.send(Note::Event(Box::new(event)));
        Box::pin(async {})
    }
}

/// Honeytoken files of the manifest: path → (manifest id, kind).
pub type HoneytokenPaths = BTreeMap<String, (String, Option<String>)>;

/// Where the command line's template honeytokens come from.
#[derive(Clone, Debug)]
pub struct TokenCtx {
    /// The node's honeytoken values.
    pub source: Arc<NodeHoneytokens>,
    /// Decoy id.
    pub decoy: String,
    /// Profile the service is bound to.
    pub profile: String,
    /// Placement → declared kind.
    pub kinds: Arc<BTreeMap<String, String>>,
}

impl TokenCtx {
    /// The token reference of a placement, when the descriptor declares it.
    pub fn token<'a>(&'a self, placement: &'a str) -> Option<TokenRef<'a>> {
        let kind = self.kinds.get(placement)?;
        Some(TokenRef {
            decoy: &self.decoy,
            profile: &self.profile,
            pack: None,
            token: placement,
            kind,
        })
    }
}

/// What a pump needs besides the session.
#[derive(Clone)]
pub struct PumpConfig {
    /// `ssh` or `telnet`.
    pub protocol: &'static str,
    /// Credential verdicts and honey accounts.
    pub auth: Arc<HoneyAuth>,
    /// The identification string the SSH persona sends.
    pub server_version: Option<String>,
    /// Capture bounds.
    pub capture: CaptureSpec,
    /// Honeytoken files.
    pub honeytokens: Arc<HoneytokenPaths>,
    /// Template honeytokens.
    pub tokens: Option<TokenCtx>,
}

#[derive(Default)]
struct PendingCommand {
    interface: &'static str,
    seq: u64,
    line: String,
    words: Vec<String>,
    context: String,
    output: Vec<u8>,
    output_truncated: bool,
    source: Option<ShellSource>,
    extra: Map<String, Value>,
    /// Files the command wrote: path → (cause of the first write, bytes written). One file
    /// event per path is emitted with the command, carrying the final content.
    files: BTreeMap<String, (Option<String>, u64)>,
}

/// Most files tracked per command; beyond it, file events are emitted as writes happen.
const MAX_FILES_PER_COMMAND: usize = 256;
/// Most forwarded channels whose last bytes are kept to find a password split between two
/// messages.
const MAX_FORWARD_SCANS: usize = 64;

struct StoredBody {
    place: Place,
    sha256: String,
    size: u64,
    truncated: bool,
    referenced: bool,
    /// It holds a persona password: the object is marked.
    holds: bool,
}

impl StoredBody {
    /// Stored, or waiting to be.
    fn kept(&self) -> bool {
        self.place.get().is_none_or(Option::is_some)
    }
}

fn len_of(data: &[u8]) -> u64 {
    u64::try_from(data.len()).unwrap_or(u64::MAX)
}

/// The object at `place`, when it was stored.
fn stored_at(place: &Place) -> Option<ObjectRef> {
    place.get().cloned().flatten()
}

/// Says in `extra` that the content an event is about was not stored.
fn not_stored(extra: &mut Map<String, Value>, sha256: &str, size: u64) {
    extra.insert("stored".into(), json!(false));
    extra.insert("body_sha256".into(), json!(sha256));
    extra.insert("body_size".into(), json!(size));
}

/// Turns one session's notes into events.
pub struct Pump {
    ctx: SessionCtx,
    cfg: PumpConfig,
    stored_bytes: u64,
    /// The objects waiting for the store.
    objects: Bodies,
    /// The password scan of each forwarded channel.
    forwards: BTreeMap<u32, PasswordScan>,
    pending: BTreeMap<u32, PendingCommand>,
    bodies: HashMap<String, StoredBody>,
    sequence: u64,
    /// File-transfer operations reported, and those past the capture bound.
    file_ops: u64,
    file_ops_dropped: u64,
}

fn cut(s: &str) -> String {
    crate::shared::redact::cut_bytes(s, MAX_FIELD)
}

fn hex_sha256(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn split_path(path: &str) -> (String, String, Option<String>) {
    let (dir, name) = match path.rfind('/') {
        Some(i) => (
            path.get(..i).filter(|d| !d.is_empty()).unwrap_or("/"),
            path.get(i.saturating_add(1)..).unwrap_or_default(),
        ),
        None => ("", path),
    };
    let ext = name
        .rfind('.')
        .filter(|i| *i > 0)
        .and_then(|i| name.get(i.saturating_add(1)..))
        .filter(|e| !e.is_empty())
        .map(str::to_owned);
    (dir.to_owned(), name.to_owned(), ext)
}

fn basis(source: ShellSource) -> Basis {
    match source {
        ShellSource::Exact => Basis::Exact,
        ShellSource::Real => Basis::Twin,
        ShellSource::Degraded => Basis::Degraded,
        ShellSource::Synthetic => Basis::Synthetic,
    }
}

fn snake<T: serde::Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(Value::String(s)) => s,
        Ok(other) => other.to_string(),
        Err(_) => "unknown".into(),
    }
}

/// Longest serialised engine value copied into an event (certificates, security keys).
const MAX_JSON: usize = 16 * 1024;

/// The JSON of `v`, or a marker with its size when it is larger than [`MAX_JSON`].
fn bounded_json<T: serde::Serialize>(v: &T) -> Value {
    match serde_json::to_string(v) {
        Ok(text) if text.len() <= MAX_JSON => serde_json::from_str(&text).unwrap_or(Value::Null),
        Ok(text) => json!({"omitted_bytes": text.len()}),
        Err(_) => Value::Null,
    }
}

fn file_protocol(p: FileProtocol) -> &'static str {
    match p {
        FileProtocol::Sftp => "sftp",
        FileProtocol::Scp => "scp",
    }
}

fn ssh_detail() -> SshDetail {
    SshDetail::default()
}

impl Pump {
    /// A pump for one session.
    pub fn new(ctx: SessionCtx, cfg: PumpConfig) -> Self {
        let objects = Bodies::start(
            ctx.recorder.clone(),
            ctx.emitter.clone(),
            Bounds {
                objects: cfg.capture.max_queued_objects,
                bytes: cfg.capture.max_queued_bytes,
                timeout: Duration::from_millis(cfg.capture.store_timeout_ms),
            },
            ctx.cancel.clone(),
        );
        Self {
            ctx,
            cfg,
            stored_bytes: 0,
            objects,
            forwards: BTreeMap::new(),
            pending: BTreeMap::new(),
            bodies: HashMap::new(),
            sequence: 0,
            file_ops: 0,
            file_ops_dropped: 0,
        }
    }

    /// Runs until [`Note::Close`] or until every sender is gone.
    pub async fn run(mut self, mut rx: mpsc::Receiver<Note>, telemetry: Telemetry) {
        while let Some(note) = rx.recv().await {
            if matches!(note, Note::Close) {
                break;
            }
            Box::pin(self.handle(note, &telemetry)).await;
        }
        rx.close();
        while let Ok(note) = rx.try_recv() {
            if !matches!(note, Note::Close) {
                Box::pin(self.handle(note, &telemetry)).await;
            }
        }
        let channels: Vec<u32> = self.pending.keys().copied().collect();
        for c in channels {
            self.flush(c, None).await;
        }
        self.unreferenced_bodies().await;
        let lost = self.objects.finish().await;
        if lost > 0 {
            self.anomaly(
                "service",
                "bodies_not_stored",
                format!(
                    "{lost} objects of the session were not stored: the store refused them or \
                     did not keep up"
                ),
            )
            .await;
        }
        if self.file_ops_dropped > 0 {
            self.anomaly(
                "service",
                "file_operations_not_reported",
                format!(
                    "{} file-transfer operations beyond the first {} were not reported",
                    self.file_ops_dropped, self.cfg.capture.max_file_operations
                ),
            )
            .await;
        }
        let dropped = telemetry.dropped();
        if dropped > 0 {
            // Node-wide count of dropped service events (the event below is the report).
            self.ctx
                .metrics
                .service_events_dropped
                .fetch_add(dropped, std::sync::atomic::Ordering::Relaxed);
            self.anomaly(
                "service",
                "telemetry_dropped",
                format!("{dropped} telemetry items dropped (queue full)"),
            )
            .await;
        }
    }

    /// Builds and emits the event of `payload`. Boxed, so that the large event value lives
    /// on the heap and not in the frames of the handlers' many arms.
    fn emit_payload(&self, payload: Payload) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.objects.settle().await;
            let event = self.ctx.emitter.event(payload);
            self.ctx.emitter.emit(event).await;
        })
    }

    /// The same for a command (a transaction), with the basis of its answer.
    fn emit_command(&self, payload: Payload, source: Option<ShellSource>) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.objects.settle().await;
            let mut event = self.ctx.emitter.transaction_event(payload);
            if let Some(s) = source {
                annotate_response(&mut event, basis(s), None);
            }
            self.ctx.emitter.emit(event).await;
        })
    }

    async fn anomaly(&self, protocol: &str, code: &str, detail: String) {
        self.emit_payload(Payload::Anomaly(AnomalyDetail {
            protocol: Some(protocol.to_owned()),
            code: Some(code.to_owned()),
            detail: Some(cut(&detail)),
            ..AnomalyDetail::default()
        }))
        .await;
    }

    /// Queues `data` to be stored, within the session budget. The place is filled with
    /// nothing when it is not stored: no data, over the budget, or a store that does not keep
    /// up. `holds`: it may hold a password, and is marked so.
    async fn store(&mut self, role: BodyRole, label: &str, data: Vec<u8>, holds: bool) -> Place {
        let size = len_of(&data);
        if data.is_empty()
            || self.stored_bytes.saturating_add(size) > self.cfg.capture.max_session_bytes
        {
            let nowhere = Place::default();
            nowhere.set(None);
            return nowhere;
        }
        self.stored_bytes = self.stored_bytes.saturating_add(size);
        let mut meta = BodyMeta::new(role);
        meta.label = Some(access::label(label, holds));
        meta.media_type = Some("application/octet-stream".into());
        self.objects.keep(meta, data).await
    }

    /// The `ssh` event `d` of `data`, of which `total` bytes were received: the object as
    /// `<what>_data` once it is stored, and `<what>_truncated` when that holds not all of
    /// them. `holds`: it may hold a password.
    #[allow(clippy::too_many_arguments)]
    async fn ssh_body(
        &mut self,
        mut d: SshDetail,
        what: &'static str,
        role: BodyRole,
        label: &str,
        data: Vec<u8>,
        total: u64,
        holds: bool,
    ) {
        let size = len_of(&data);
        let short = size < total;
        if data.is_empty() {
            if short {
                d.extra.insert(format!("{what}_truncated"), json!(true));
            }
            return self.ssh_event(d).await;
        }
        let sha256 = hex_sha256(&data);
        let place = self.store(role, label, data, holds).await;
        let mut event = self.ctx.emitter.event(Payload::Ssh(d));
        let at = place.clone();
        let later = Box::new(move || {
            let stored = stored_at(&at);
            if let Some(d) = event.rshoney.ssh.as_mut() {
                if short || stored.is_none() {
                    d.extra.insert(format!("{what}_truncated"), json!(true));
                }
                match stored.and_then(|o| serde_json::to_value(o).ok()) {
                    Some(o) => {
                        d.extra.insert(format!("{what}_data"), o);
                        if holds {
                            d.extra.insert("access".into(), json!("credential"));
                        }
                    }
                    None => not_stored(&mut d.extra, &sha256, size),
                }
            }
            event
        });
        self.objects.emit(Some(&place), later).await;
    }

    async fn credential(
        &self,
        captured: &CapturedCredential,
        decision: &AuthDecision,
        extra: Map<String, Value>,
    ) {
        let mut c = CredentialAttempt::from_captured(self.cfg.protocol, captured, Some(decision));
        c.credential.honey_account = Some(self.cfg.auth.is_honey_credential(captured));
        c.credential.extra.extend(extra);
        self.emit_payload(Payload::Credential(c)).await;
    }

    async fn handle(&mut self, note: Note, telemetry: &Telemetry) {
        match note {
            Note::Ssh(e) => self.ssh(*e).await,
            Note::SshFile(e) => self.ssh_file(*e).await,
            Note::Telnet(e) => self.telnet(*e).await,
            Note::TelnetSummary(s) => self.telnet_summary(&s).await,
            Note::TypedAhead {
                channel,
                data,
                took,
            } => self.typed_ahead(channel, &data, &took).await,
            Note::Shell { channel, record } => self.shell(channel, *record).await,
            Note::Written {
                path,
                data,
                truncated,
            } => {
                telemetry.release(u64::try_from(data.len()).unwrap_or(u64::MAX));
                self.written(path, data, truncated).await
            }
            Note::ExecInput {
                channel,
                data,
                bytes,
            } => self.exec_input(channel, data, bytes).await,
            Note::RefusedData {
                channel,
                data,
                bytes,
                messages,
            } => self.refused_data(channel, data, bytes, messages).await,
            Note::Flush { channel, exit_code } => self.flush(channel, exit_code).await,
            Note::CommandExtra { channel, extra } => {
                if let Some(p) = self.pending.get_mut(&channel) {
                    p.extra.extend(*extra);
                }
            }
            Note::TwinSecret {
                channel,
                context,
                command,
                credential,
            } => {
                // No decision: whether the machine took it is not known.
                let mut c = CredentialAttempt::from_captured(self.cfg.protocol, &credential, None);
                c.credential.honey_account = Some(self.cfg.auth.is_honey_credential(&credential));
                c.credential
                    .extra
                    .insert("context".into(), json!(cut(&context)));
                if let Some(command) = command {
                    c.credential
                        .extra
                        .insert("command".into(), json!(cut(&command)));
                }
                c.credential.extra.insert("in_session".into(), json!(true));
                c.credential.extra.insert("channel".into(), json!(channel));
                c.credential.extra.insert("twin".into(), json!(true));
                self.emit_payload(Payload::Credential(c)).await;
            }
            Note::TwinTyped {
                channel,
                data,
                bytes,
            } => self.twin_typed(channel, data, bytes).await,
            Note::Event(event) => {
                self.objects.settle().await;
                self.ctx.emitter.emit(*event).await;
            }
            Note::Anomaly {
                protocol,
                code,
                detail,
            } => self.anomaly(protocol, &code, detail).await,
            Note::Close => {}
        }
    }

    // -----------------------------------------------------------------------------------------
    // SSH
    // -----------------------------------------------------------------------------------------

    fn ssh_event(&self, detail: SshDetail) -> BoxFuture<'_, ()> {
        self.emit_payload(Payload::Ssh(detail))
    }

    /// The standard input a command read, raw: what was kept of it as an object, and how much
    /// there was. It is where `sudo -S`, `passwd` and the like take a password from, so the
    /// object is marked, unless the same bytes were stored as a file (`cat > file`): those are
    /// one object, and a file is marked only when it holds a password of the persona.
    async fn exec_input(&mut self, channel: u32, data: Vec<u8>, bytes: u64) {
        let sha256 = hex_sha256(&data);
        let filed = self.bodies.values().any(|b| b.sha256 == sha256 && b.kept());
        let holds = !filed || self.cfg.auth.contains_password(&data);
        let mut d = ssh_detail();
        d.channel = Some(SshChannel {
            id: Some(channel),
            ..SshChannel::default()
        });
        d.extra.insert("input_bytes".into(), json!(bytes));
        // Truncated: cut before it got here, or no object for what did.
        self.ssh_body(
            d,
            "input",
            BodyRole::Upload,
            "ssh-exec-input",
            data,
            bytes,
            holds,
        )
        .await;
    }

    /// What was typed on a shell carried to a twin, raw: what was kept of it as an object,
    /// marked as holding what was typed at password prompts, and how much there was.
    async fn twin_typed(&mut self, channel: u32, data: Vec<u8>, bytes: u64) {
        let mut d = ssh_detail();
        d.channel = Some(SshChannel {
            id: Some(channel),
            ..SshChannel::default()
        });
        d.extra.insert("typed_bytes".into(), json!(bytes));
        self.ssh_body(
            d,
            "typed",
            BodyRole::Upload,
            "ssh-twin-typed",
            data,
            bytes,
            true,
        )
        .await;
    }

    /// Data no program was given: what was kept of it as an object, and how much there was.
    async fn refused_data(
        &mut self,
        channel: Option<u32>,
        data: Vec<u8>,
        bytes: u64,
        messages: u64,
    ) {
        let mut d = ssh_detail();
        d.channel = Some(SshChannel {
            id: channel,
            ..SshChannel::default()
        });
        d.extra.insert("refused_bytes".into(), json!(bytes));
        d.extra.insert("refused_messages".into(), json!(messages));
        self.ssh_body(
            d,
            "refused",
            BodyRole::Other,
            "ssh-refused-data",
            data,
            bytes,
            true,
        )
        .await;
    }

    async fn ssh(&mut self, e: SshEvent) {
        match e {
            SshEvent::ClientIdentification {
                text,
                software_version,
                comments,
                pre_lines,
                crlf,
                ..
            } => {
                let mut d = ssh_detail();
                d.client_version = Some(cut(&text));
                d.server_version = self.cfg.server_version.clone();
                d.extra
                    .insert("software_version".into(), json!(cut(&software_version)));
                if let Some(c) = comments {
                    d.extra.insert("comments".into(), json!(cut(&c)));
                }
                d.extra.insert("pre_lines".into(), json!(pre_lines.len()));
                d.extra.insert("crlf".into(), json!(crlf));
                self.ssh_event(d).await;
            }
            SshEvent::ClientKexInit {
                raw,
                parsed,
                hassh_algorithms,
                hassh,
                rekey,
                trailing_bytes,
            } => {
                let (sha256, size) = (hex_sha256(&raw), len_of(&raw));
                let place = self
                    .store(BodyRole::Other, "ssh-client-kexinit", raw.to_vec(), false)
                    .await;
                let mut d = ssh_detail();
                d.hassh = Some(hassh);
                d.hassh_string = Some(cut(&hassh_algorithms));
                d.server_version = self.cfg.server_version.clone();
                d.kex = Some(SshKexInit {
                    kex_algorithms: Some(parsed.kex_algorithms),
                    server_host_key_algorithms: Some(parsed.server_host_key_algorithms),
                    encryption_client_to_server: Some(parsed.encryption_client_to_server),
                    encryption_server_to_client: Some(parsed.encryption_server_to_client),
                    mac_client_to_server: Some(parsed.mac_client_to_server),
                    mac_server_to_client: Some(parsed.mac_server_to_client),
                    compression_client_to_server: Some(parsed.compression_client_to_server),
                    compression_server_to_client: Some(parsed.compression_server_to_client),
                    first_kex_follows: Some(parsed.first_kex_packet_follows),
                    ..SshKexInit::default()
                });
                d.extra.insert("rekey".into(), json!(rekey));
                if trailing_bytes {
                    d.extra.insert("trailing_bytes".into(), json!(true));
                }
                let mut event = self.ctx.emitter.event(Payload::Ssh(d));
                let at = place.clone();
                let later = Box::new(move || {
                    if let Some(d) = event.rshoney.ssh.as_mut() {
                        match (stored_at(&at), d.kex.as_mut()) {
                            (Some(o), Some(kex)) => kex.raw = Some(o),
                            _ => not_stored(&mut d.extra, &sha256, size),
                        }
                    }
                    event
                });
                self.objects.emit(Some(&place), later).await;
            }
            SshEvent::Negotiated {
                algorithms,
                strict_kex,
                client_ext_info,
                rekey,
            } => {
                let mut d = ssh_detail();
                d.negotiated = Some(SshNegotiated {
                    kex: Some(algorithms.kex),
                    host_key: Some(algorithms.host_key),
                    cipher_client_to_server: Some(algorithms.cipher_client_to_server),
                    cipher_server_to_client: Some(algorithms.cipher_server_to_client),
                    mac_client_to_server: Some(algorithms.mac_client_to_server),
                    mac_server_to_client: Some(algorithms.mac_server_to_client),
                    ..SshNegotiated::default()
                });
                d.extra.insert("strict_kex".into(), json!(strict_kex));
                d.extra
                    .insert("client_ext_info".into(), json!(client_ext_info));
                d.extra.insert("rekey".into(), json!(rekey));
                self.ssh_event(d).await;
            }
            SshEvent::ClientExtInfo { extensions } => {
                let mut d = ssh_detail();
                let ext: Vec<Value> = extensions
                    .iter()
                    .take(64)
                    .map(|(k, v)| json!([cut(k), cut(v)]))
                    .collect();
                d.extra.insert("client_ext_info".into(), Value::Array(ext));
                self.ssh_event(d).await;
            }
            SshEvent::Auth(a) => {
                let decision = if a.accepted {
                    a.policy_decision.clone()
                } else {
                    AuthDecision::Reject
                };
                let mut extra = Map::new();
                extra.insert("attempt".into(), json!(a.index));
                extra.insert("method".into(), json!(cut(&a.method)));
                extra.insert("service_requested".into(), json!(cut(&a.service)));
                extra.insert(
                    "policy_accepted".into(),
                    json!(matches!(a.policy_decision, AuthDecision::Accept { .. })),
                );
                if let Some(s) = a.with_signature {
                    extra.insert("with_signature".into(), json!(s));
                }
                if let Some(s) = &a.signature {
                    extra.insert("signature".into(), json!(snake(s)));
                }
                if !a.responses.is_empty() {
                    extra.insert("responses".into(), json!(a.responses.len()));
                }
                if let Some(c) = &a.certificate {
                    extra.insert("certificate".into(), bounded_json(c));
                }
                if let Some(k) = &a.security_key {
                    extra.insert("security_key".into(), bounded_json(k));
                }
                self.credential(&a.credential, &decision, extra).await;
                // The raw bytes: a new password need not be text.
                if let Some(new) = &a.new_secret {
                    let changed = CapturedCredential {
                        mechanism: "password-change".into(),
                        username: a.credential.username.clone(),
                        domain: None,
                        workstation: None,
                        secret: new.clone(),
                    };
                    let mut extra = Map::new();
                    extra.insert("attempt".into(), json!(a.index));
                    self.credential(&changed, &AuthDecision::Reject, extra)
                        .await;
                }
            }
            SshEvent::ChannelOpen {
                channel_type,
                server_channel,
                refused,
                window,
                max_packet,
                socket_path,
                ..
            } => {
                let mut d = ssh_detail();
                d.channel = Some(SshChannel {
                    id: server_channel,
                    channel_type: Some(cut(&channel_type)),
                    ..SshChannel::default()
                });
                d.extra.insert("window".into(), json!(window));
                d.extra.insert("max_packet".into(), json!(max_packet));
                if let Some(code) = refused {
                    d.extra.insert("refused".into(), json!(code));
                }
                if let Some(path) = socket_path {
                    d.extra.insert("socket_path".into(), json!(cut(&path)));
                }
                self.ssh_event(d).await;
            }
            SshEvent::DirectTcpip {
                host,
                port,
                originator,
                originator_port,
                accepted,
            } => {
                let mut d = ssh_detail();
                d.channel = Some(SshChannel {
                    channel_type: Some("direct-tcpip".into()),
                    target_host: Some(cut(&host)),
                    target_port: u16::try_from(port).ok(),
                    ..SshChannel::default()
                });
                d.extra.insert("originator".into(), json!(cut(&originator)));
                d.extra
                    .insert("originator_port".into(), json!(originator_port));
                d.extra.insert("accepted".into(), json!(accepted));
                self.ssh_event(d).await;
            }
            SshEvent::ForwardData { channel, data } => {
                let keep = data.len().min(self.cfg.capture.max_forward_bytes);
                // A password can be split between two messages of the channel.
                if self.forwards.len() >= MAX_FORWARD_SCANS && !self.forwards.contains_key(&channel)
                {
                    self.forwards.pop_first();
                }
                let holds = self
                    .forwards
                    .entry(channel)
                    .or_insert_with(|| PasswordScan::new(self.cfg.auth.clone()))
                    .feed(&data);
                let mut d = ssh_detail();
                d.channel = Some(SshChannel {
                    id: Some(channel),
                    channel_type: Some("direct-tcpip".into()),
                    ..SshChannel::default()
                });
                d.extra.insert("forward_bytes".into(), json!(data.len()));
                let total = len_of(&data);
                let kept = data.get(..keep).unwrap_or_default().to_vec();
                self.ssh_body(
                    d,
                    "forward",
                    BodyRole::Other,
                    "ssh-forward-data",
                    kept,
                    total,
                    holds,
                )
                .await;
            }
            SshEvent::RemoteForward {
                request,
                address,
                port,
                accepted,
            } => {
                let mut d = ssh_detail();
                d.channel = Some(SshChannel {
                    request: Some(cut(&request)),
                    target_host: Some(cut(&address)),
                    target_port: u16::try_from(port).ok(),
                    ..SshChannel::default()
                });
                d.extra.insert("accepted".into(), json!(accepted));
                self.ssh_event(d).await;
            }
            SshEvent::GlobalRequest {
                name,
                want_reply,
                data,
            } => {
                let mut d = ssh_detail();
                d.extra.insert("global_request".into(), json!(cut(&name)));
                d.extra.insert("want_reply".into(), json!(want_reply));
                d.extra.insert("data_bytes".into(), json!(data.len()));
                self.ssh_event(d).await;
            }
            SshEvent::ChannelRequest {
                channel,
                request,
                want_reply,
                success,
            } => {
                // Requests with their own event are reported there.
                if matches!(
                    request.as_str(),
                    "pty-req" | "env" | "shell" | "exec" | "subsystem" | "window-change" | "signal"
                ) {
                    return;
                }
                let mut d = ssh_detail();
                d.channel = Some(SshChannel {
                    id: Some(channel),
                    request: Some(cut(&request)),
                    ..SshChannel::default()
                });
                d.extra.insert("want_reply".into(), json!(want_reply));
                d.extra.insert("success".into(), json!(success));
                self.ssh_event(d).await;
            }
            SshEvent::PtyRequest {
                channel,
                term,
                cols,
                rows,
                width_px,
                height_px,
                modes,
            } => {
                let mut d = ssh_detail();
                d.channel = Some(SshChannel {
                    id: Some(channel),
                    request: Some("pty-req".into()),
                    term: Some(cut(&term)),
                    ..SshChannel::default()
                });
                d.extra.insert(
                    "size".into(),
                    json!({"cols": cols, "rows": rows, "width_px": width_px, "height_px": height_px}),
                );
                d.extra.insert("modes".into(), json!(hex::encode(modes)));
                self.ssh_event(d).await;
            }
            SshEvent::Env {
                channel,
                name,
                value,
                accepted,
            } => {
                let mut d = ssh_detail();
                d.channel = Some(SshChannel {
                    id: Some(channel),
                    request: Some("env".into()),
                    env_name: Some(cut(&name)),
                    env_value: Some(cut(&value)),
                    ..SshChannel::default()
                });
                d.extra.insert("accepted".into(), json!(accepted));
                self.ssh_event(d).await;
            }
            SshEvent::Shell { channel } => {
                let mut d = ssh_detail();
                d.channel = Some(SshChannel {
                    id: Some(channel),
                    request: Some("shell".into()),
                    ..SshChannel::default()
                });
                self.ssh_event(d).await;
            }
            SshEvent::Exec { channel, text, .. } => {
                let mut d = ssh_detail();
                d.channel = Some(SshChannel {
                    id: Some(channel),
                    request: Some("exec".into()),
                    ..SshChannel::default()
                });
                d.exec = Some(SshExec {
                    command: Some(cut(&text)),
                    ..SshExec::default()
                });
                self.ssh_event(d).await;
            }
            SshEvent::Subsystem { channel, name } => {
                let mut d = ssh_detail();
                d.channel = Some(SshChannel {
                    id: Some(channel),
                    request: Some("subsystem".into()),
                    subsystem: Some(cut(&name)),
                    ..SshChannel::default()
                });
                self.ssh_event(d).await;
            }
            SshEvent::Signal { channel, name } => {
                let mut d = ssh_detail();
                d.channel = Some(SshChannel {
                    id: Some(channel),
                    request: Some("signal".into()),
                    ..SshChannel::default()
                });
                d.extra.insert("signal".into(), json!(cut(&name)));
                self.ssh_event(d).await;
            }
            SshEvent::Anomaly { kind, detail } => {
                self.anomaly("ssh", &snake(&kind), detail).await;
            }
            SshEvent::ClientDebug { message } => {
                let mut d = ssh_detail();
                d.extra.insert("client_debug".into(), json!(cut(&message)));
                self.ssh_event(d).await;
            }
            SshEvent::ServiceRequest { service } => {
                let mut d = ssh_detail();
                d.extra
                    .insert("service_request".into(), json!(cut(&service)));
                self.ssh_event(d).await;
            }
            // Reported elsewhere (credential events, raw stream, session summary).
            SshEvent::AuthSuccess { .. }
            | SshEvent::KexComplete { .. }
            | SshEvent::WindowChange { .. }
            | SshEvent::ChannelData { .. }
            | SshEvent::SessionEnded { .. }
            | SshEvent::Disconnected { .. } => {}
        }
    }

    // -----------------------------------------------------------------------------------------
    // SSH file transfer
    // -----------------------------------------------------------------------------------------

    async fn ssh_file(&mut self, e: FileEvent) {
        match e {
            FileEvent::SftpStarted {
                channel,
                client_version,
                server_version,
                client_extensions,
            } => {
                let mut d = ssh_detail();
                d.channel = Some(SshChannel {
                    id: Some(channel),
                    subsystem: Some("sftp".into()),
                    ..SshChannel::default()
                });
                let ext: Vec<Value> = client_extensions
                    .iter()
                    .take(64)
                    .map(|(k, v)| json!([cut(k), cut(v)]))
                    .collect();
                d.extra.insert(
                    "sftp".into(),
                    json!({"client_version": client_version, "server_version": server_version,
                           "client_extensions": ext}),
                );
                self.ssh_event(d).await;
            }
            FileEvent::ScpStarted {
                channel,
                mode,
                recursive,
                preserve,
                target_is_dir,
                paths,
                command,
            } => {
                let mut d = ssh_detail();
                d.channel = Some(SshChannel {
                    id: Some(channel),
                    request: Some("exec".into()),
                    ..SshChannel::default()
                });
                let paths: Vec<String> = paths.iter().take(64).map(|p| cut(p)).collect();
                d.extra.insert(
                    "scp".into(),
                    json!({"mode": snake(&mode), "recursive": recursive, "preserve": preserve,
                           "target_is_dir": target_is_dir, "paths": paths, "command": cut(&command)}),
                );
                self.ssh_event(d).await;
            }
            FileEvent::Operation {
                channel,
                protocol,
                operation,
                path,
                target,
                error,
                status,
            } => {
                let mut extra = Map::new();
                if let Some(e) = error {
                    extra.insert("error".into(), json!(snake(&e)));
                }
                if let Some(s) = status {
                    extra.insert("status".into(), json!(s));
                }
                self.file_operation(
                    channel,
                    protocol,
                    &operation,
                    &path,
                    target.as_deref(),
                    extra,
                )
                .await;
            }
            FileEvent::Download {
                channel,
                protocol,
                path,
                bytes,
            } => {
                let mut extra = Map::new();
                extra.insert("bytes_sent".into(), json!(bytes));
                self.file_operation(channel, protocol, "download", &path, None, extra)
                    .await;
                if let Some((token, kind)) = self.cfg.honeytokens.get(&path).cloned() {
                    self.honeytoken(&path, &token, kind.as_deref(), bytes).await;
                }
            }
            FileEvent::Upload {
                channel,
                protocol,
                path,
                size,
                captured,
                truncated,
                sha256,
                complete,
            } => {
                let mut extra = Map::new();
                extra.insert("channel".into(), json!(channel));
                extra.insert("size".into(), json!(size));
                extra.insert("captured".into(), json!(captured));
                extra.insert("complete".into(), json!(complete));
                if truncated {
                    extra.insert("capture_truncated".into(), json!(true));
                }
                self.upload_event(&path, file_protocol(protocol), &sha256, size, extra)
                    .await;
            }
            FileEvent::ProtocolError {
                channel,
                protocol,
                detail,
            } => {
                self.anomaly(
                    file_protocol(protocol),
                    "protocol_error",
                    format!("channel {channel}: {detail}"),
                )
                .await;
            }
            FileEvent::ClientMessage {
                channel,
                fatal,
                text,
            } => {
                let mut d = ssh_detail();
                d.channel = Some(SshChannel {
                    id: Some(channel),
                    ..SshChannel::default()
                });
                d.extra.insert(
                    "scp_client_message".into(),
                    json!({"fatal": fatal, "text": cut(&text)}),
                );
                self.ssh_event(d).await;
            }
        }
    }

    /// One SFTP or SCP request as a command event (`interface` `sftp` or `scp`), within the
    /// capture's bound on operations per session.
    async fn file_operation(
        &mut self,
        channel: u32,
        protocol: FileProtocol,
        operation: &str,
        path: &str,
        target: Option<&str>,
        mut extra: Map<String, Value>,
    ) {
        if self.file_ops >= self.cfg.capture.max_file_operations {
            self.file_ops_dropped = self.file_ops_dropped.saturating_add(1);
            return;
        }
        let seq = self.file_ops;
        self.file_ops = self.file_ops.saturating_add(1);
        let interface = file_protocol(protocol);
        let mut args = vec![cut(path)];
        if let Some(t) = target {
            args.push(cut(t));
        }
        let line = format!("{operation} {}", args.join(" "));
        extra.insert("channel".into(), json!(channel));
        let mut detail = CommandDetail {
            interface: Some(interface.to_owned()),
            sequence: Some(seq),
            ..CommandDetail::default()
        };
        detail.extra = extra;
        let process = Process {
            command_line: Some(cut(&line)),
            name: Some(cut(operation)),
            args: Some(args),
            ..Process::default()
        };
        self.emit_command(
            Payload::Command(CommandExecution {
                process,
                detail: Some(detail),
            }),
            None,
        )
        .await;
    }

    /// The file event of an SFTP or SCP upload, referencing the body the upload sink stored
    /// (the engine's digest when the body was not kept).
    async fn upload_event(
        &mut self,
        path: &str,
        via: &str,
        sha256: &str,
        size: u64,
        extra: Map<String, Value>,
    ) {
        let (dir, name, ext) = split_path(path);
        let mut holds = false;
        let (place, digest, stored, truncated) = match self.bodies.get_mut(path) {
            Some(b) if b.sha256 == sha256 => {
                b.referenced = true;
                holds = b.holds;
                (
                    Some(b.place.clone()),
                    b.sha256.clone(),
                    Some(b.size),
                    b.truncated,
                )
            }
            _ => (None, sha256.to_owned(), None, false),
        };
        let mut artifact = ArtifactDetail {
            id: Some(ArtifactId::generate(self.ctx.env.as_ref()).to_string()),
            origin: Some(ArtifactOrigin::Upload),
            names: Some(vec![cut(path)]),
            via: Some(via.to_owned()),
            ..ArtifactDetail::default()
        };
        artifact.extra = extra;
        if truncated {
            artifact
                .extra
                .insert("content_truncated".into(), json!(true));
        }
        let file = rsh_core::event::File {
            name: Some(cut(&name)),
            path: Some(cut(path)),
            directory: Some(cut(&dir)),
            extension: ext.map(|e| cut(&e)),
            size: stored.or(Some(size)),
            hash: Some(Hashes {
                sha256: Some(digest),
                ..Hashes::default()
            }),
            ..rsh_core::event::File::default()
        };
        self.file_with_object(FileArtifact { file, artifact }, place, holds)
            .await;
    }

    /// Emits the event of a file, naming the object at `place` once it is stored. `holds`:
    /// the content has a password of the persona.
    async fn file_with_object(&mut self, file: FileArtifact, place: Option<Place>, holds: bool) {
        let mut event = self.ctx.emitter.event(Payload::File(file));
        let at = place.clone();
        let later = Box::new(move || {
            let size = event.file.as_ref().and_then(|f| f.size).unwrap_or_default();
            if let (Some(at), Some(artifact)) = (at, event.rshoney.artifact.as_mut()) {
                artifact.object = stored_at(&at);
                if artifact.object.is_none() {
                    if size > 0 {
                        artifact.extra.insert("stored".into(), json!(false));
                    }
                } else if holds {
                    artifact.extra.insert("access".into(), json!("credential"));
                }
            }
            event
        });
        self.objects.emit(place.as_ref(), later).await;
    }

    // -----------------------------------------------------------------------------------------
    // Telnet
    // -----------------------------------------------------------------------------------------

    async fn telnet(&mut self, e: TelnetEvent) {
        match e.kind {
            TelnetEventKind::Credential {
                step,
                credential,
                username_raw,
                decision,
                attempt,
            } => {
                let mut extra = Map::new();
                extra.insert("step".into(), json!(step));
                extra.insert("attempt".into(), json!(attempt));
                if let Some(raw) = username_raw {
                    extra.insert("username_hex".into(), json!(hex::encode(raw)));
                }
                self.credential(&credential, &decision, extra).await;
            }
            TelnetEventKind::Line {
                stage: Stage::Login,
                step,
                edited,
                redacted: false,
                end,
                fate,
                keystrokes,
                arrivals,
                gaps_ms,
                duration_ms,
                ..
            } => {
                let seq = self.sequence;
                self.sequence = self.sequence.saturating_add(1);
                let mut line = LineDetail {
                    protocol: Some("telnet".into()),
                    verb: Some("login".into()),
                    argument: Some(cut(&String::from_utf8_lossy(&edited))),
                    raw: Some(cut(&String::from_utf8_lossy(&edited))),
                    state: Some("login".into()),
                    sequence: Some(seq),
                    ..LineDetail::default()
                };
                line.extra.insert("step".into(), json!(step));
                line.extra.insert("end".into(), json!(snake(&end)));
                line.extra.insert("fate".into(), json!(snake(&fate)));
                line.extra.insert(
                    "typing".into(),
                    json!({"keystrokes": keystrokes, "arrivals": arrivals,
                           "gaps_ms": gaps_ms, "duration_ms": duration_ms}),
                );
                self.emit_payload(Payload::Line(LineCommand { line, email: None }))
                    .await;
            }
            TelnetEventKind::Anomaly { kind, detail, raw } => {
                let detail = if raw.is_empty() {
                    detail
                } else {
                    let keep = raw.len().min(64);
                    format!(
                        "{detail} [{}]",
                        hex::encode(raw.get(..keep).unwrap_or_default())
                    )
                };
                self.anomaly("telnet", &snake(&kind), detail).await;
            }
            _ => {}
        }
    }

    async fn telnet_summary(&mut self, s: &TelnetSummary) {
        let fp = &s.fingerprint;
        let mut line = LineDetail {
            protocol: Some("telnet".into()),
            verb: Some("negotiation".into()),
            argument: Some(cut(&fp.negotiation_signature())),
            state: Some("summary".into()),
            sequence: Some(self.sequence),
            ..LineDetail::default()
        };
        if let Ok(v) = serde_json::to_value(fp) {
            line.extra.insert("client_fingerprint".into(), v);
        }
        line.extra.insert(
            "counters".into(),
            json!({"credentials": s.credentials, "failed_attempts": s.failed_attempts,
                   "lines": s.lines, "commands": s.commands, "anomalies": s.anomalies}),
        );
        self.emit_payload(Payload::Line(LineCommand { line, email: None }))
            .await;
    }

    // -----------------------------------------------------------------------------------------
    // Command line
    // -----------------------------------------------------------------------------------------

    async fn shell(&mut self, channel: u32, record: EventRecord) {
        let max_output = self.cfg.capture.max_output_bytes;
        match record.event {
            ShellEvent::CommandLine {
                seq,
                raw,
                parsed,
                context,
            } => {
                self.flush(channel, None).await;
                let (interface, words) = match &parsed {
                    ParsedLine::Cli { path, .. } => ("cli", path.clone()),
                    ParsedLine::Shell { commands, .. } => (
                        "shell",
                        commands
                            .first()
                            .map(|c| c.words.clone())
                            .unwrap_or_default(),
                    ),
                };
                let mut extra = Map::new();
                if let Ok(v) = serde_json::to_value(&parsed) {
                    extra.insert("parsed".into(), v);
                }
                if raw.b64.is_some() {
                    extra.insert("raw_b64".into(), json!(raw.b64));
                }
                self.pending.insert(
                    channel,
                    PendingCommand {
                        interface,
                        seq,
                        line: cut(&raw.text),
                        words,
                        context: cut(&context),
                        extra,
                        ..PendingCommand::default()
                    },
                );
            }
            ShellEvent::Output { source, text, .. } => {
                if let Some(p) = self.pending.get_mut(&channel) {
                    let bytes = text.to_bytes();
                    let room = max_output.saturating_sub(p.output.len());
                    if bytes.len() > room {
                        p.output_truncated = true;
                    }
                    p.output
                        .extend_from_slice(bytes.get(..bytes.len().min(room)).unwrap_or_default());
                    // The least exact source of the answer wins.
                    p.source = Some(match (p.source, source) {
                        (Some(ShellSource::Degraded), _) | (_, ShellSource::Degraded) => {
                            ShellSource::Degraded
                        }
                        (Some(ShellSource::Synthetic), _) | (_, ShellSource::Synthetic) => {
                            ShellSource::Synthetic
                        }
                        (Some(ShellSource::Real), _) | (_, ShellSource::Real) => ShellSource::Real,
                        _ => ShellSource::Exact,
                    });
                }
            }
            ShellEvent::Miss {
                reason, answered, ..
            } => {
                if let Some(p) = self.pending.get_mut(&channel) {
                    if let Ok(v) = serde_json::to_value(&reason) {
                        p.extra.insert("miss".into(), v);
                    }
                    p.source = Some(answered);
                }
            }
            ShellEvent::Degraded { reason } => {
                if let Some(p) = self.pending.get_mut(&channel) {
                    p.extra.insert("degraded".into(), json!(cut(&reason)));
                }
            }
            ShellEvent::ConfigChanged { path, op, .. } => {
                if let Some(p) = self.pending.get_mut(&channel) {
                    let list = p
                        .extra
                        .entry("config_changes")
                        .or_insert_with(|| Value::Array(Vec::new()));
                    if let Value::Array(a) = list
                        && a.len() < 64
                    {
                        a.push(json!({"path": path, "op": op}));
                    }
                }
            }
            ShellEvent::ModeChanged { from, to, .. } => {
                if let Some(p) = self.pending.get_mut(&channel) {
                    p.extra
                        .insert("mode_change".into(), json!({"from": from, "to": to}));
                }
            }
            ShellEvent::ExecutionAttempt {
                path,
                argv,
                sha256,
                kind,
                detail,
                outcome,
            } => {
                if let Some(p) = self.pending.get_mut(&channel) {
                    p.extra.insert(
                        "execution_attempt".into(),
                        json!({"path": cut(&path), "argv": argv.iter().take(64).map(|a| cut(a)).collect::<Vec<_>>(),
                               "sha256": sha256, "kind": kind, "detail": detail, "outcome": outcome}),
                    );
                }
            }
            ShellEvent::Credential {
                context,
                credential,
                accepted,
            } => {
                let decision = if accepted {
                    AuthDecision::Accept {
                        principal: credential.username.clone().unwrap_or_default(),
                    }
                } else {
                    AuthDecision::Reject
                };
                let mut extra = Map::new();
                extra.insert("context".into(), json!(cut(&context)));
                extra.insert("in_session".into(), json!(true));
                self.credential(&credential, &decision, extra).await;
            }
            ShellEvent::FileWritten {
                path, bytes, cause, ..
            } => {
                let tracked = match self.pending.get_mut(&channel) {
                    Some(p)
                        if p.files.contains_key(&path) || p.files.len() < MAX_FILES_PER_COMMAND =>
                    {
                        let e = p
                            .files
                            .entry(path.clone())
                            .or_insert_with(|| (Some(snake(&cause)), 0));
                        e.1 = e.1.saturating_add(bytes);
                        true
                    }
                    _ => false,
                };
                if !tracked {
                    self.file_event(&path, Some(snake(&cause)), Some(bytes))
                        .await;
                }
            }
            ShellEvent::FileRead { path, bytes } => {
                if let Some((token, kind)) = self.cfg.honeytokens.get(&path).cloned() {
                    self.honeytoken(&path, &token, kind.as_deref(), bytes).await;
                }
            }
            ShellEvent::HoneytokenServed { placement, seq } => {
                let planted_in = format!("{}:template:{}", self.cfg.protocol, cut(&placement));
                let known = self
                    .cfg
                    .tokens
                    .as_ref()
                    .and_then(|t| Some((t, t.token(&placement)?)));
                let mut d = match known {
                    Some((t, r)) => t.source.emitted(&r, &self.ctx.conn.session_id, &planted_in),
                    None => HoneytokenDetail {
                        action: Some(HoneytokenAction::Emitted),
                        planted_decoy: Some(self.ctx.conn.decoy_id.clone()),
                        planted_session: Some(self.ctx.conn.session_id.clone()),
                        planted_in: Some(planted_in),
                        ..HoneytokenDetail::default()
                    },
                };
                d.extra.insert("command_sequence".into(), json!(seq));
                self.emit_payload(Payload::Honeytoken(d)).await;
            }
            ShellEvent::DownloadAttempt {
                tool,
                argv,
                url,
                outcome,
                status,
                bytes,
                sha256,
                saved_as,
            } => {
                let mut detail = OutboundDetail {
                    verdict: Some(if outcome == "fetched" {
                        OutboundVerdict::Simulated
                    } else {
                        OutboundVerdict::Denied
                    }),
                    url: Some(cut(&url)),
                    ..OutboundDetail::default()
                };
                detail.extra.insert("tool".into(), json!(cut(&tool)));
                detail.extra.insert(
                    "argv".into(),
                    json!(argv.iter().take(64).map(|a| cut(a)).collect::<Vec<_>>()),
                );
                detail.extra.insert("outcome".into(), json!(outcome));
                detail.extra.insert("status".into(), json!(status));
                detail.extra.insert("bytes".into(), json!(bytes));
                detail.extra.insert("sha256".into(), json!(sha256));
                detail.extra.insert("saved_as".into(), json!(saved_as));
                detail.extra.insert("from".into(), json!("emulated_shell"));
                self.emit_payload(Payload::Outbound(OutboundAttempt {
                    target: Endpoint {
                        address: Some(cut(&url)),
                        ..Endpoint::default()
                    },
                    url: Some(Url {
                        original: Some(cut(&url)),
                        ..Url::default()
                    }),
                    detail,
                }))
                .await;
            }
            ShellEvent::Anomaly { kind, detail } => {
                let protocol = self
                    .pending
                    .get(&channel)
                    .map(|p| p.interface)
                    .unwrap_or("command_line");
                self.anomaly(protocol, &cut(&kind), detail).await;
            }
            ShellEvent::SessionStarted { .. }
            | ShellEvent::SessionEnded { .. }
            | ShellEvent::FileDeleted { .. }
            | ShellEvent::FileModeChanged { .. }
            | ShellEvent::DirectoryChanged { .. }
            | ShellEvent::Signal { .. }
            | ShellEvent::WindowChanged { .. } => {}
        }
    }

    async fn honeytoken(&self, path: &str, token: &str, kind: Option<&str>, bytes: u64) {
        let mut d = HoneytokenDetail {
            id: token.parse::<HoneytokenId>().ok().map(|_| token.to_owned()),
            kind: kind.and_then(|k| k.parse::<HoneytokenKind>().ok()),
            action: Some(HoneytokenAction::Emitted),
            planted_decoy: Some(self.ctx.conn.decoy_id.clone()),
            planted_session: Some(self.ctx.conn.session_id.clone()),
            planted_in: Some(cut(path)),
            ..HoneytokenDetail::default()
        };
        d.extra.insert("token_ref".into(), json!(cut(token)));
        if let Some(k) = kind {
            d.extra.insert("token_kind".into(), json!(cut(k)));
        }
        d.extra.insert("bytes_read".into(), json!(bytes));
        self.emit_payload(Payload::Honeytoken(d)).await;
    }

    async fn written(&mut self, path: String, data: Vec<u8>, truncated: bool) {
        let sha256 = hex_sha256(&data);
        let size = len_of(&data);
        let same = self
            .bodies
            .get(&path)
            .is_some_and(|b| b.sha256 == sha256 && b.kept());
        if same {
            return;
        }
        let pending = self.pending.values().any(|p| p.files.contains_key(&path));
        if let Some(prev) = self.bodies.get(&path)
            && !prev.referenced
            && !pending
        {
            // An earlier version was never reported by the command line: report it now.
            self.file_event(&path, None, None).await;
        }
        let label = format!("file:{path}");
        let holds = self.cfg.auth.contains_password(&data);
        let place = self.store(BodyRole::Upload, &label, data, holds).await;
        self.bodies.insert(
            path,
            StoredBody {
                place,
                sha256,
                size,
                truncated,
                referenced: false,
                holds,
            },
        );
    }

    async fn file_event(&mut self, path: &str, cause: Option<String>, written: Option<u64>) {
        let (dir, name, ext) = split_path(path);
        let body = self.bodies.get_mut(path);
        let mut holds = false;
        let (place, sha256, size, truncated) = match body {
            Some(b) => {
                b.referenced = true;
                holds = b.holds;
                (
                    Some(b.place.clone()),
                    Some(b.sha256.clone()),
                    Some(b.size),
                    b.truncated,
                )
            }
            None => (None, None, None, false),
        };
        let mut artifact = ArtifactDetail {
            id: Some(ArtifactId::generate(self.ctx.env.as_ref()).to_string()),
            origin: Some(ArtifactOrigin::Dropped),
            names: Some(vec![cut(path)]),
            via: Some(self.cfg.protocol.to_owned()),
            ..ArtifactDetail::default()
        };
        if let Some(c) = cause {
            artifact.extra.insert("cause".into(), json!(c));
        }
        if let Some(n) = written {
            artifact.extra.insert("bytes_written".into(), json!(n));
        }
        if truncated {
            artifact
                .extra
                .insert("content_truncated".into(), json!(true));
        }
        let file = rsh_core::event::File {
            name: Some(cut(&name)),
            path: Some(cut(path)),
            directory: Some(cut(&dir)),
            extension: ext.map(|e| cut(&e)),
            size,
            hash: sha256.map(|s| Hashes {
                sha256: Some(s),
                ..Hashes::default()
            }),
            ..rsh_core::event::File::default()
        };
        self.file_with_object(FileArtifact { file, artifact }, place, holds)
            .await;
    }

    async fn unreferenced_bodies(&mut self) {
        let paths: Vec<String> = self
            .bodies
            .iter()
            .filter(|(_, b)| !b.referenced)
            .map(|(p, _)| p.clone())
            .collect();
        for p in paths {
            self.file_event(&p, None, None).await;
        }
    }

    /// The lines typed on `channel` that its command line never ran: received, and neither
    /// answered nor run.
    async fn typed_ahead(&mut self, channel: u32, data: &[u8], took: &Taken) {
        self.flush(channel, None).await;
        let (lines, left_out) = first_and_last(took.left_of(data), MAX_TYPED_COMMANDS);
        if left_out > 0 {
            self.anomaly(
                "service",
                "typed_lines_not_reported",
                format!(
                    "channel {channel}: {left_out} lines typed behind a running command, \
                     between the first and the last {}, are not reported",
                    MAX_TYPED_COMMANDS / 2
                ),
            )
            .await;
        }
        for line in lines {
            let text = cut(&line);
            let words: Vec<String> = text
                .split_whitespace()
                .take(256)
                .map(str::to_owned)
                .collect();
            let mut detail = CommandDetail {
                interface: Some("shell".into()),
                ..CommandDetail::default()
            };
            detail.extra.insert("channel".into(), json!(channel));
            detail.extra.insert("answered".into(), json!(false));
            detail.extra.insert("executed".into(), json!(false));
            let process = Process {
                name: words.first().cloned(),
                args: Some(words),
                command_line: Some(text),
                ..Process::default()
            };
            self.emit_payload(Payload::Command(CommandExecution {
                process,
                detail: Some(detail),
            }))
            .await;
        }
    }

    async fn flush(&mut self, channel: u32, exit_code: Option<i64>) {
        let Some(mut p) = self.pending.remove(&channel) else {
            return;
        };
        let files = std::mem::take(&mut p.files);
        let bytes = std::mem::take(&mut p.output);
        let output_bytes = bytes.len();
        let output = if self.cfg.capture.store_command_output && !bytes.is_empty() {
            let label = format!("command-output:{}", p.seq);
            let (sha256, size) = (hex_sha256(&bytes), len_of(&bytes));
            let place = self.store(BodyRole::Response, &label, bytes, false).await;
            Some((place, sha256, size))
        } else {
            None
        };
        let mut detail = CommandDetail {
            interface: Some(p.interface.to_owned()),
            sequence: Some(p.seq),
            synthetic: Some(p.source == Some(ShellSource::Synthetic)),
            ..CommandDetail::default()
        };
        detail.extra = p.extra;
        detail.extra.insert("channel".into(), json!(channel));
        detail
            .extra
            .insert("output_bytes".into(), json!(output_bytes));
        if p.output_truncated {
            detail.extra.insert("output_truncated".into(), json!(true));
        }
        let process = Process {
            command_line: Some(p.line),
            name: p.words.first().map(|w| cut(w)),
            args: Some(p.words.iter().take(256).map(|w| cut(w)).collect()),
            // A command run on a twin does not say where it ran.
            working_directory: (p.interface == "shell" && !p.context.is_empty())
                .then_some(p.context.clone()),
            exit_code,
            ..Process::default()
        };
        if p.interface == "cli" {
            detail.extra.insert("mode".into(), json!(p.context));
        }
        let command = Payload::Command(CommandExecution {
            process,
            detail: Some(detail),
        });
        match output {
            None => self.emit_command(command, p.source).await,
            Some((place, sha256, size)) => {
                let mut event = self.ctx.emitter.transaction_event(command);
                if let Some(s) = p.source {
                    annotate_response(&mut event, basis(s), None);
                }
                let at = place.clone();
                let later = Box::new(move || {
                    if let Some(d) = event.rshoney.command.as_mut() {
                        d.output = stored_at(&at);
                        if d.output.is_none() {
                            not_stored(&mut d.extra, &sha256, size);
                        }
                    }
                    event
                });
                self.objects.emit(Some(&place), later).await;
            }
        }
        for (path, (cause, bytes)) in files {
            self.file_event(&path, cause, Some(bytes)).await;
        }
    }
}

/// Most lines typed ahead that are reported for one command line: the first and the last
/// half of them, with the count of those between.
const MAX_TYPED_COMMANDS: usize = 64;
/// Most things a command line took that are remembered for one channel, and their most text.
/// The oldest are forgotten: only the last of what was typed is kept too.
const MAX_TOOK: usize = 8192;
const MAX_TOOK_BYTES: usize = 128 * 1024;
/// How far past the oldest waiting line a line that ran is looked for. Bounds the work of
/// one report.
const MAX_LOOKAHEAD: usize = 1024;

/// The first and the last `most / 2` of `lines` when there are more than `most`, and how
/// many were left out.
fn first_and_last(mut lines: Vec<String>, most: usize) -> (Vec<String>, usize) {
    let left_out = lines.len().saturating_sub(most);
    if left_out > 0 {
        let head = most / 2;
        lines.drain(head..head.saturating_add(left_out));
    }
    (lines, left_out)
}

/// One thing a command line took of its input.
#[derive(Debug)]
enum Took {
    /// A line it ran (empty for a blank one), without the space around it.
    Ran(String),
    /// A password typed at one of its prompts, once or several times.
    Secret(String),
}

/// What one command line took, oldest first. Each command line has its own, so that one
/// given the channel number of another is not compared with what that one ran.
#[derive(Debug, Default)]
pub struct Taken {
    took: VecDeque<Took>,
    bytes: usize,
}

impl Taken {
    /// Notes what `event` of the command line says it took of its input.
    pub(super) fn record(&mut self, event: &ShellEvent) {
        match event {
            ShellEvent::CommandLine { raw, .. } => {
                for line in raw.text.split('\n') {
                    self.push(Took::Ran(line.trim().to_owned()));
                }
            }
            ShellEvent::Credential { credential, .. } => {
                let secret = match &credential.secret {
                    CapturedSecret::Plaintext { password } => Some(password.clone()),
                    CapturedSecret::PlaintextBytes { password } => {
                        Some(String::from_utf8_lossy(password).into_owned())
                    }
                    _ => None,
                };
                if let Some(secret) = secret {
                    self.push(Took::Secret(secret.trim().to_owned()));
                }
            }
            _ => {}
        }
    }

    fn push(&mut self, took: Took) {
        let len = |t: &Took| match t {
            Took::Ran(s) | Took::Secret(s) => s.len(),
        };
        self.bytes = self.bytes.saturating_add(len(&took));
        self.took.push_back(took);
        while self.took.len() > MAX_TOOK || self.bytes > MAX_TOOK_BYTES {
            let Some(old) = self.took.pop_front() else {
                break;
            };
            self.bytes = self.bytes.saturating_sub(len(&old));
        }
    }

    /// The lines of `typed` that none of what was taken accounts for, in the order typed.
    /// A line is accounted for by its own text, not by its place, so a blank one, or one a
    /// command read as its input, costs no other. A line edited with control keys (recalled
    /// from the history, completed, changed in the middle) no longer reads like what ran:
    /// it goes with the next command run while it is the oldest one waiting. What cannot be
    /// told stays reported.
    fn left_of(&self, typed: &[u8]) -> Vec<String> {
        let mut waiting: VecDeque<(String, bool)> = typed_lines(typed)
            .into_iter()
            .map(|l| (String::from_utf8_lossy(&l.text).trim().to_owned(), l.keys))
            .collect();
        for took in &self.took {
            match took {
                Took::Ran(ran) => match waiting.front() {
                    Some((text, _)) if text == ran => {
                        waiting.pop_front();
                    }
                    // A blank line that ran only ever stands for a blank one.
                    Some((text, true)) if !ran.is_empty() || text.is_empty() => {
                        waiting.pop_front();
                    }
                    _ if !ran.is_empty() => {
                        let mut near = waiting.iter().take(MAX_LOOKAHEAD);
                        if let Some(i) = near.position(|(text, _)| text == ran) {
                            waiting.drain(..=i);
                        }
                    }
                    _ => {}
                },
                Took::Secret(secret) => {
                    while waiting.front().is_some_and(|(text, _)| text == secret) {
                        waiting.pop_front();
                    }
                }
            }
        }
        let secret = |text: &str| {
            self.took
                .iter()
                .any(|t| matches!(t, Took::Secret(s) if s == text))
        };
        waiting
            .into_iter()
            .map(|(text, _)| text)
            .filter(|text| !text.is_empty() && !secret(text))
            .collect()
    }
}

/// One line a terminal's line discipline would take from what was typed.
#[derive(Debug, PartialEq, Eq)]
struct TypedLine {
    text: Vec<u8>,
    /// Control keys went into it that a line editor reads as more than erasing.
    keys: bool,
}

/// The lines of `typed`: ended by CR or LF, edited by backspace and DEL, dropped by `^C` and
/// `^U`, escape sequences left out. Blank lines that no control key went into are left out;
/// an unterminated last line counts.
fn typed_lines(typed: &[u8]) -> Vec<TypedLine> {
    let mut lines = Vec::new();
    let mut line: Vec<u8> = Vec::new();
    let mut keys = false;
    let mut end = |line: &mut Vec<u8>, keys: &mut bool| {
        let text = std::mem::take(line);
        let keys = std::mem::take(keys);
        if keys || text.iter().any(|c| !c.is_ascii_whitespace()) {
            lines.push(TypedLine { text, keys });
        }
    };
    let mut bytes = typed.iter().copied().peekable();
    while let Some(b) = bytes.next() {
        match b {
            b'\r' | b'\n' => end(&mut line, &mut keys),
            0x08 | 0x7F => {
                line.pop();
            }
            0x03 | 0x15 => {
                line.clear();
                keys = false;
            }
            0x1B => {
                keys = true;
                // `ESC [ ... final` or `ESC O x`; anything else takes one byte.
                if bytes.next_if(|c| *c == b'[' || *c == b'O').is_some() {
                    for c in bytes.by_ref() {
                        if (0x40..=0x7E).contains(&c) {
                            break;
                        }
                    }
                } else {
                    bytes.next();
                }
            }
            b'\t' => {
                keys = true;
                line.push(b);
            }
            0x00 => {}
            0x01..=0x1F => keys = true,
            _ => line.push(b),
        }
    }
    end(&mut line, &mut keys);
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_lines_follow_the_line_discipline() {
        let typed = b"ls -la\r\n\rrm x\x7fy\recho a\x03echo b\r\x1b[Apwd\rpartial";
        let lines: Vec<(String, bool)> = typed_lines(typed)
            .iter()
            .map(|l| (String::from_utf8_lossy(&l.text).into_owned(), l.keys))
            .collect();
        let plain = |s: &str| (s.to_owned(), false);
        assert_eq!(
            lines,
            [
                plain("ls -la"),
                plain("rm y"),
                plain("echo b"),
                ("pwd".to_owned(), true),
                plain("partial"),
            ]
        );
    }

    fn left(took: &[Took], typed: &str) -> Vec<String> {
        let mut taken = Taken::default();
        for t in took {
            taken.push(match t {
                Took::Ran(s) => Took::Ran(s.clone()),
                Took::Secret(s) => Took::Secret(s.clone()),
            });
        }
        taken.left_of(typed.as_bytes())
    }

    fn ran(line: &str) -> Took {
        Took::Ran(line.to_owned())
    }

    #[test]
    fn a_blank_line_costs_no_line_typed_ahead() {
        // Enter alone, then a slow command with two lines typed behind it.
        let blanks = [ran(""), ran(""), ran(""), ran("sleep 30")];
        assert_eq!(
            left(&blanks, "\r\r\rsleep 30\recho typed-a\recho typed-b\r"),
            ["echo typed-a", "echo typed-b"]
        );
        // A line erased to nothing runs as a blank one.
        assert_eq!(
            left(&[ran(""), ran("sleep 30")], "ab\x7f\x7f\rsleep 30\rid\r"),
            ["id"]
        );
    }

    #[test]
    fn recalled_completed_and_read_lines_are_not_reported_as_waiting() {
        // Recalled with the arrow key.
        assert_eq!(
            left(
                &[ran("ls"), ran("ls"), ran("sleep 30")],
                "ls\r\x1b[A\rsleep 30\rls\r"
            ),
            ["ls"]
        );
        // Completed with TAB.
        assert_eq!(
            left(&[ran("cat /etc/passwd")], "cat /etc/pas\t\rid\r"),
            ["id"]
        );
        // Read by a command as its input, before the next one ran.
        assert_eq!(
            left(
                &[ran("read x"), ran("sleep 30")],
                "read x\rfoo\rsleep 30\rid\r"
            ),
            ["id"]
        );
        // The arrow key with no history gives a blank line: it must not take the next one.
        assert_eq!(left(&[ran(""), ran("id")], "\x1b[A\rid\rw\r"), ["w"]);
        // A continued command is run as its lines.
        assert_eq!(
            left(&[ran("echo 'a"), ran("b'")], "echo 'a\rb'\runame\r"),
            ["uname"]
        );
        // Given up with ^C at the continuation prompt: received, and not run.
        assert_eq!(left(&[], "echo 'a\r\x03"), ["echo 'a"]);
    }

    #[test]
    fn a_password_typed_at_a_prompt_is_not_a_command() {
        let took = [
            ran("passwd"),
            Took::Secret("s3cret".to_owned()),
            ran("sleep 30"),
        ];
        assert_eq!(
            left(&took, "passwd\rs3cret\rs3cret\rsleep 30\rid\r"),
            ["id"]
        );
    }

    #[test]
    fn the_first_and_last_of_many_typed_lines_are_reported() {
        let lines: Vec<String> = (0..100).map(|i| i.to_string()).collect();
        let (kept, left_out) = first_and_last(lines.clone(), 64);
        assert_eq!((kept.len(), left_out), (64, 36));
        assert_eq!(kept[..32], lines[..32]);
        assert_eq!(kept[32..], lines[68..]);
        assert_eq!(
            first_and_last(lines[..64].to_vec(), 64),
            (lines[..64].to_vec(), 0)
        );
    }

    #[test]
    fn what_a_channel_took_is_bounded() {
        let mut taken = Taken::default();
        for i in 0..MAX_TOOK + 10 {
            taken.push(ran(&format!("echo {i}")));
        }
        assert_eq!(taken.took.len(), MAX_TOOK);
        taken.push(ran(&"x".repeat(MAX_TOOK_BYTES)));
        assert_eq!(taken.took.len(), 1);
        taken.push(ran(&"y".repeat(MAX_TOOK_BYTES + 1)));
        assert_eq!((taken.took.len(), taken.bytes), (0, 0));
    }

    proptest::proptest! {
        #[test]
        fn any_bytes_split_without_panicking(data in proptest::collection::vec(proptest::num::u8::ANY, 0..2048)) {
            let lines = typed_lines(&data);
            proptest::prop_assert!(lines.iter().map(|l| l.text.len()).sum::<usize>() <= data.len());
        }
    }

    #[test]
    fn paths_split_into_directory_name_and_extension() {
        assert_eq!(
            split_path("/tmp/x.sh"),
            ("/tmp".into(), "x.sh".into(), Some("sh".into()))
        );
        assert_eq!(split_path("/a"), ("/".into(), "a".into(), None));
        assert_eq!(
            split_path("/.profile"),
            ("/".into(), ".profile".into(), None)
        );
        assert_eq!(split_path("x."), ("".into(), "x.".into(), None));
    }

    #[test]
    fn long_fields_are_cut_on_a_character_boundary() {
        let s = "é".repeat(MAX_FIELD);
        let c = cut(&s);
        assert!(c.len() <= MAX_FIELD);
        assert!(c.chars().all(|ch| ch == 'é'));
    }

    #[tokio::test]
    async fn a_full_queue_counts_drops() {
        let (t, _rx) = Telemetry::new(16, 1024);
        for _ in 0..40 {
            t.send(Note::Flush {
                channel: 0,
                exit_code: None,
            });
        }
        assert_eq!(t.dropped(), 24);
    }

    #[tokio::test]
    async fn queued_file_content_is_bounded() {
        let (t, mut rx) = Telemetry::new(64, 100);
        t.send_written("/a".into(), vec![0; 60], false);
        t.send_written("/b".into(), vec![0; 60], false);
        assert_eq!(t.dropped(), 1);
        if let Some(Note::Written { data, .. }) = rx.recv().await {
            t.release(data.len() as u64);
        }
        t.send_written("/c".into(), vec![0; 60], false);
        assert_eq!(t.dropped(), 1);
    }
}
