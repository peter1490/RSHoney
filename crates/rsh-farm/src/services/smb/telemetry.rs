//! The engine handler of one SMB session and the task that turns what the engine reports
//! into farm events.
//!
//! The engine calls [`SessionHandler::event`] synchronously; events are queued on a bounded
//! [`Bridge`] and the session's [`Telemetry`] task publishes them: `rshoney.smb` for the
//! protocol (negotiate fingerprint material, tree connects, opens, listings, pipes and RPC
//! calls such as share enumeration), `rshoney.credential` for every authentication attempt,
//! `rshoney.file` for every file written (stored in the recording, never executed or
//! interpreted), `rshoney.honeytoken` when a honey file is opened or read, and
//! `rshoney.anomaly`. Repeated operations on one path are reported once; every session has
//! an event budget.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use rsh_base::{AuthDecision, CapturedCredential, CapturedSecret, ConnInfo, TokenExchangeFactory};
use rsh_core::event::{
    ArtifactDetail, ArtifactOrigin, Event, File, FileArtifact, Hashes, Payload, SmbDetail,
};
use rsh_core::ids::ArtifactId;
use rsh_proto_smb::{
    CachingScope, SessionPrincipal, SmbEvent, SmbFilesystem, SmbHandler, SmbSummary, Upload,
};
use rsh_recorder::BodyRole;
use rsh_vfs::{Actor, FileHandle, VPath};
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;

use super::descriptor::ServiceLimits;
use super::shares::{OpenFiles, PathAnomaly, ShareFs, ShareWorld, TokenHits};
use crate::services::SessionCtx;
use crate::shared::access;
use crate::shared::auth::HoneyAuth;
use crate::shared::boxed::{self, boxed};
use crate::shared::honeytokens::{NodeHoneytokens, TokenRef};
use crate::shared::windows::{
    Bridge, Budget, anomaly_event, capped_str, count_request, credential_event, hex_capped, label,
    store_object,
};

/// Engine name in events (`rshoney.credential.service`, anomalies).
pub const SERVICE: &str = "smb";
/// Name of the engine-to-bus queue in `events_dropped` events.
pub const QUEUE: &str = "smb-bridge";
/// Name of the per-session budget in `events_dropped` events.
pub const BUDGET: &str = "smb-session-budget";
/// Distinct operations remembered per session to report each once.
const MAX_SEEN: usize = 4096;
/// Bytes of written data copied into a write event (the file itself is stored at close).
const WRITE_EXCERPT: usize = 64;
/// Bytes of the negotiate request copied into its event as hex (all of it is stored).
const NEGOTIATE_EXCERPT: usize = 1024;
/// Bytes of a registry value copied into its event as hex.
const DATA_EXCERPT: usize = 256;
/// Uploaded files listed in one service event.
const MAX_LINKED: usize = 8;
/// Byte ranges shown of one `LOCK` request; `elements` counts all of them.
const MAX_RANGES: usize = 16;

/// The shares of an instance, by upper-cased name.
pub type Shares = BTreeMap<String, Arc<ShareWorld>>;

/// What the engine and the shares report.
#[derive(Debug)]
pub enum Work {
    /// An engine event.
    Smb(Box<SmbEvent>),
    /// A path anomaly seen by a share's virtual filesystem.
    Path(PathAnomaly),
    /// An engine `FileClose` event and the handle its open held (to read a written file
    /// back through, then close).
    Close(Box<SmbEvent>, Option<FileHandle>),
    /// Handles of opens the engine did not make (refused `CREATE`), to close: share (upper
    /// case) and handle.
    Discard(Vec<(String, FileHandle)>),
}

/// The engine handler of one session.
pub struct SessionHandler {
    /// Token exchanges for `SESSION_SETUP`.
    pub ntlm: Arc<dyn TokenExchangeFactory>,
    /// Disk shares.
    pub shares: Arc<Shares>,
    /// The actor whose overlay the session sees.
    pub actor: Actor,
    /// Honey files opened.
    pub hits: Arc<TokenHits>,
    /// Queue to the telemetry task.
    pub bridge: Arc<Bridge<Work>>,
    /// The session's open handles.
    pub open_files: Arc<OpenFiles>,
    /// The connections this one shares opens, locks and changes with.
    pub scope: Arc<CachingScope>,
}

impl SessionHandler {
    /// The handle-table key of `path` on `share` (empty for a share without a filesystem).
    fn key(&self, share: &str, path: &str) -> String {
        self.shares
            .get(&share.to_uppercase())
            .map(|w| w.path_key(path))
            .unwrap_or_default()
    }
}

impl SmbHandler for SessionHandler {
    fn caching_scope(&self, _conn: &ConnInfo) -> Option<Arc<CachingScope>> {
        Some(self.scope.clone())
    }

    /// Called by the engine in order: the outcome of a `CREATE` keeps or releases the handle
    /// opened for it; a closed open releases its handle, closed by the telemetry task once the
    /// written file is read back.
    fn event(&self, _conn: &ConnInfo, event: SmbEvent) {
        match &event {
            SmbEvent::FileOpen {
                share,
                path,
                status,
                ..
            } => {
                let released = self.open_files.opened(
                    &share.to_uppercase(),
                    &self.key(share, path),
                    *status == 0,
                );
                self.bridge.push(Work::Smb(Box::new(event)));
                if !released.is_empty() {
                    self.bridge.push(Work::Discard(released));
                }
            }
            SmbEvent::FileClose {
                share,
                path,
                bytes_written,
                ..
            } => {
                let handle = self.open_files.released(
                    &share.to_uppercase(),
                    &self.key(share, path),
                    *bytes_written > 0,
                );
                self.bridge.push(Work::Close(Box::new(event), handle));
            }
            _ => self.bridge.push(Work::Smb(Box::new(event))),
        }
    }

    fn token_exchange(&self) -> &dyn TokenExchangeFactory {
        &*self.ntlm
    }

    fn filesystem(
        &self,
        share: &str,
        _session: &SessionPrincipal,
    ) -> Option<Arc<dyn SmbFilesystem>> {
        let world = self.shares.get(&share.to_uppercase())?.clone();
        Some(Arc::new(
            ShareFs::new(world, self.actor.clone(), self.hits.clone())
                .with_open_files(self.open_files.clone()),
        ))
    }
}

/// Name of an SMB2 dialect revision as clients print it.
pub fn dialect_name(d: u16) -> String {
    match d {
        0x0202 => "2.0.2".into(),
        0x0210 => "2.1".into(),
        0x0300 => "3.0".into(),
        0x0302 => "3.0.2".into(),
        0x0311 => "3.1.1".into(),
        0x02FF => "2.???".into(),
        other => format!("{other:#06x}"),
    }
}

fn status_hex(s: u32) -> String {
    format!("0x{s:08X}")
}

/// The file name, directory and extension of a share path.
fn split_path(path: &str) -> (Option<String>, Option<String>, Option<String>) {
    let trimmed = path.trim_end_matches('\\');
    let (dir, name) = match trimmed.rsplit_once('\\') {
        Some((d, n)) => (if d.is_empty() { "\\" } else { d }, n),
        None => ("\\", trimmed),
    };
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_owned())
        .filter(|e| !e.is_empty() && e.len() <= 16);
    (
        (!name.is_empty()).then(|| capped_str(name)),
        Some(capped_str(dir)),
        ext,
    )
}

/// The files a command line names that the client had written.
fn uploads(list: &[Upload]) -> Value {
    Value::Array(
        list.iter()
            .take(MAX_LINKED)
            .map(|u| {
                json!({
                    "share": capped_str(&u.share),
                    "path": capped_str(&u.path),
                    "size": u.size,
                })
            })
            .collect(),
    )
}

/// The start of registry data read as UTF-16.
fn utf16_text(data: &[u8]) -> String {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .take(4096)
        .filter_map(|c| c.try_into().ok().map(u16::from_le_bytes))
        .collect();
    String::from_utf16_lossy(&units)
        .trim_end_matches('\0')
        .to_owned()
}

/// The task publishing one session's events.
pub struct Telemetry {
    ctx: SessionCtx,
    auth: Arc<HoneyAuth>,
    shares: Arc<Shares>,
    actor: Actor,
    hits: Arc<TokenHits>,
    open_files: Arc<OpenFiles>,
    honeytokens: Arc<NodeHoneytokens>,
    profile: String,
    limits: ServiceLimits,
    budget: Budget,
    seen: HashSet<String>,
    stored: u32,
    dialect: Option<u16>,
    client_guid: Option<String>,
}

impl std::fmt::Debug for Telemetry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Telemetry")
            .field("session", &self.ctx.conn.session_id)
            .finish_non_exhaustive()
    }
}

/// What the telemetry task needs besides the session.
#[derive(Clone)]
pub struct TelemetryDeps {
    /// Credential policy (honey accounts).
    pub auth: Arc<HoneyAuth>,
    /// Disk shares.
    pub shares: Arc<Shares>,
    /// Node honeytoken values.
    pub honeytokens: Arc<NodeHoneytokens>,
    /// Profile reference the tokens are planted by.
    pub profile: String,
    /// Service limits.
    pub limits: ServiceLimits,
}

impl Telemetry {
    /// The task of one session; it closes the handles `open_files` releases.
    pub fn new(
        ctx: SessionCtx,
        deps: TelemetryDeps,
        actor: Actor,
        hits: Arc<TokenHits>,
        open_files: Arc<OpenFiles>,
    ) -> Self {
        Self {
            budget: Budget::new(deps.limits.max_events, deps.limits.kept_events, BUDGET),
            ctx,
            auth: deps.auth,
            shares: deps.shares,
            actor,
            hits,
            open_files,
            honeytokens: deps.honeytokens,
            profile: deps.profile,
            limits: deps.limits,
            seen: HashSet::new(),
            stored: 0,
            dialect: None,
            client_guid: None,
        }
    }

    /// Publishes everything queued until the bridge closes.
    pub async fn run(mut self, mut rx: mpsc::Receiver<Work>) -> Self {
        while let Some(w) = rx.recv().await {
            match w {
                Work::Smb(e) => self.smb(*e, None).await,
                Work::Path(a) => self.path_anomaly(a).await,
                Work::Close(e, handle) => {
                    let share = match &*e {
                        SmbEvent::FileClose { share, .. } => share.to_uppercase(),
                        _ => String::new(),
                    };
                    self.smb(*e, handle.as_ref()).await;
                    if let Some(h) = handle {
                        self.close_handle(&share, &h).await;
                    }
                }
                Work::Discard(handles) => {
                    for (share, h) in handles {
                        self.close_handle(&share, &h).await;
                    }
                }
            }
        }
        self
    }

    /// Closes a handle the engine released (rsh-vfs reports a written file as an upload,
    /// and drops a deleted file with its last handle).
    async fn close_handle(&self, share: &str, handle: &FileHandle) {
        if let Some(world) = self.shares.get(share)
            && let Err(e) = world.vfs().close(&self.actor, handle).await
        {
            tracing::debug!(share, error = %e, "share handle close");
        }
        self.open_files.closed(share, handle);
    }

    /// Whether `key` is reported for the first time (always true once the memory is full).
    fn first(&mut self, key: String) -> bool {
        if self.seen.len() >= MAX_SEEN {
            return !self.seen.contains(&key);
        }
        self.seen.insert(key)
    }

    async fn emit(&mut self, event: Box<Event>) {
        let ctx = self.ctx.clone();
        self.budget.emit(&ctx, event).await;
    }

    fn detail(&self, command: &str) -> SmbDetail {
        SmbDetail {
            command: Some(command.to_owned()),
            dialect: self.dialect.map(dialect_name),
            client_guid: self.client_guid.clone(),
            ..SmbDetail::default()
        }
    }

    /// Client text for an event field: no account's password, capped.
    fn shown(&self, text: &str) -> String {
        capped_str(&self.auth.redacted(text))
    }

    /// Puts a command line into `d`; one too long for a field is also stored whole.
    async fn command_line(&self, d: &mut SmbDetail, command_line: &str) {
        if command_line.is_empty() {
            return;
        }
        let whole = self.auth.redacted(command_line);
        d.extra
            .insert("command_line".into(), json!(capped_str(&whole)));
        if whole.chars().count() > crate::shared::windows::MAX_EVENT_TEXT
            && let Some(o) = store_object(
                &self.ctx,
                BodyRole::Other,
                "service-command-line",
                "text/plain",
                whole.as_bytes(),
            )
            .await
        {
            d.extra.insert("command_line_object".into(), json!(o));
        }
    }

    async fn emit_smb(&mut self, d: SmbDetail) {
        let event = boxed::event(&self.ctx.emitter, Payload::Smb(d));
        self.emit(event).await;
    }

    /// One engine event; `handle`: for a `FileClose`, the handle its open held.
    async fn smb(&mut self, event: SmbEvent, handle: Option<&FileHandle>) {
        if !matches!(event, SmbEvent::Anomaly { .. }) {
            count_request(&self.ctx);
        }
        match event {
            SmbEvent::NetbiosSession {
                called_name,
                calling_name,
                accepted,
            } => {
                let mut d = self.detail("NETBIOS_SESSION_REQUEST");
                d.extra
                    .insert("called_name".into(), json!(capped_str(&called_name)));
                d.extra
                    .insert("calling_name".into(), json!(capped_str(&calling_name)));
                d.extra.insert("accepted".into(), json!(accepted));
                self.emit_smb(d).await;
            }
            SmbEvent::Smb1Negotiate {
                dialects,
                outcome,
                raw,
            } => {
                let object = store_object(
                    &self.ctx,
                    BodyRole::Other,
                    "smb1-negotiate-request",
                    "application/octet-stream",
                    &raw,
                )
                .await;
                let mut d = self.detail("SMB1_NEGOTIATE");
                d.dialects_offered =
                    Some(dialects.iter().take(64).map(|s| capped_str(s)).collect());
                d.extra
                    .insert("outcome".into(), json!(capped_str(&outcome)));
                d.extra.insert(
                    "request_hex".into(),
                    json!(hex_capped(&raw, NEGOTIATE_EXCERPT)),
                );
                if let Some(o) = object {
                    d.extra.insert("request_object".into(), json!(o));
                }
                self.emit_smb(d).await;
            }
            SmbEvent::Negotiate(info) => {
                self.dialect = info.selected_dialect;
                self.client_guid = Some(capped_str(&info.client_guid));
                let object = store_object(
                    &self.ctx,
                    BodyRole::Other,
                    "smb2-negotiate-request",
                    "application/octet-stream",
                    &info.raw,
                )
                .await;
                let mut d = self.detail("NEGOTIATE");
                d.dialects_offered = Some(info.dialects.iter().map(|x| dialect_name(*x)).collect());
                d.signing_required = Some(info.security_mode & 0x0002 != 0);
                if info.selected_dialect.is_none() {
                    d.status = Some("no_common_dialect".into());
                }
                d.extra
                    .insert("security_mode".into(), json!(info.security_mode));
                d.extra.insert(
                    "capabilities".into(),
                    json!(format!("0x{:08X}", info.capabilities)),
                );
                if let Some(t) = info.client_start_time {
                    d.extra.insert("client_start_time".into(), json!(t));
                }
                let contexts: Vec<Value> = info
                    .contexts
                    .iter()
                    .take(32)
                    .map(|c| json!({"type": c.context_type, "data_hex": hex_capped(&c.data, 256)}))
                    .collect();
                d.extra.insert("contexts".into(), Value::Array(contexts));
                d.extra.insert(
                    "request_hex".into(),
                    json!(hex_capped(&info.raw, NEGOTIATE_EXCERPT)),
                );
                if let Some(o) = object {
                    d.extra.insert("request_object".into(), json!(o));
                }
                self.emit_smb(d).await;
            }
            SmbEvent::Smb1SessionSetup {
                native_os,
                native_lan_manager,
                capabilities,
            } => {
                let mut d = self.detail("SMB1_SESSION_SETUP");
                d.native_os = Some(capped_str(&native_os));
                d.native_lanman = Some(capped_str(&native_lan_manager));
                d.extra.insert(
                    "capabilities".into(),
                    json!(format!("0x{capabilities:08X}")),
                );
                self.emit_smb(d).await;
            }
            SmbEvent::Authentication {
                session_id,
                dialect,
                mechanism,
                credential,
                decision,
                outcome,
                signing,
            } => {
                let mut extra = Map::new();
                extra.insert("smb_session_id".into(), json!(session_id));
                extra.insert("dialect".into(), json!(dialect_name(dialect)));
                extra.insert("wrapper".into(), json!(capped_str(&mechanism)));
                extra.insert("outcome".into(), json!(label(&outcome)));
                extra.insert("signing".into(), json!(signing));
                let e = boxed(|| {
                    credential_event(
                        &self.ctx,
                        &self.auth,
                        SERVICE,
                        &credential,
                        Some(&decision),
                        extra,
                    )
                });
                self.emit(e).await;
            }
            SmbEvent::AuthenticationFailed {
                session_id,
                mechanism,
                reason,
            } => {
                let credential = CapturedCredential {
                    mechanism: capped_str(&mechanism),
                    username: None,
                    domain: None,
                    workstation: None,
                    secret: CapturedSecret::None,
                };
                let mut extra = Map::new();
                extra.insert("smb_session_id".into(), json!(session_id));
                extra.insert("failure".into(), json!(capped_str(&reason)));
                let e = boxed(|| {
                    credential_event(
                        &self.ctx,
                        &self.auth,
                        SERVICE,
                        &credential,
                        Some(&AuthDecision::Reject),
                        extra,
                    )
                });
                self.emit(e).await;
            }
            SmbEvent::Logoff { session_id } => {
                let mut d = self.detail("LOGOFF");
                d.extra.insert("smb_session_id".into(), json!(session_id));
                self.emit_smb(d).await;
            }
            SmbEvent::TreeConnect {
                session_id,
                path,
                server,
                share,
                accepted,
                status,
            } => {
                let mut d = self.detail("TREE_CONNECT");
                d.share = Some(capped_str(&share));
                d.status = Some(status_hex(status));
                d.extra.insert("unc".into(), json!(capped_str(&path)));
                d.extra.insert("server".into(), json!(capped_str(&server)));
                d.extra.insert("accepted".into(), json!(accepted));
                d.extra.insert("smb_session_id".into(), json!(session_id));
                self.emit_smb(d).await;
            }
            SmbEvent::TreeDisconnect { share, .. } => {
                if self.first(format!("tdis|{}", share.to_uppercase())) {
                    let mut d = self.detail("TREE_DISCONNECT");
                    d.share = Some(capped_str(&share));
                    self.emit_smb(d).await;
                }
            }
            SmbEvent::FileOpen {
                share,
                path,
                desired_access,
                disposition,
                options,
                directory,
                action,
                status,
                ..
            } => {
                if status == 0 {
                    self.honeytoken(&share, &path, "open", None).await;
                }
                let key = format!(
                    "open|{}|{}|{status}|{}",
                    share.to_uppercase(),
                    path.to_uppercase(),
                    action.unwrap_or(u32::MAX)
                );
                if self.first(key) {
                    let mut d = self.detail("CREATE");
                    d.share = Some(capped_str(&share));
                    d.path = Some(capped_str(&path));
                    d.status = Some(status_hex(status));
                    d.file_action = Some(if action == Some(2) { "create" } else { "open" }.into());
                    d.extra.insert(
                        "desired_access".into(),
                        json!(format!("0x{desired_access:08X}")),
                    );
                    d.extra.insert("disposition".into(), json!(disposition));
                    d.extra
                        .insert("options".into(), json!(format!("0x{options:08X}")));
                    d.extra.insert("directory".into(), json!(directory));
                    if let Some(a) = action {
                        d.extra.insert("create_action".into(), json!(a));
                    }
                    self.emit_smb(d).await;
                }
            }
            SmbEvent::FileRead {
                share,
                path,
                offset,
                requested,
                returned,
                ..
            } => {
                self.honeytoken(&share, &path, "read", Some(u64::from(returned)))
                    .await;
                if self.first(format!(
                    "read|{}|{}",
                    share.to_uppercase(),
                    path.to_uppercase()
                )) {
                    let mut d = self.detail("READ");
                    d.share = Some(capped_str(&share));
                    d.path = Some(capped_str(&path));
                    d.file_action = Some("read".into());
                    d.extra.insert("offset".into(), json!(offset));
                    d.extra.insert("requested".into(), json!(requested));
                    d.extra.insert("returned".into(), json!(returned));
                    self.emit_smb(d).await;
                }
            }
            SmbEvent::FileWrite {
                share,
                path,
                offset,
                length,
                accepted,
                status,
                data,
                ..
            } => {
                let key = format!(
                    "write|{}|{}|{accepted}",
                    share.to_uppercase(),
                    path.to_uppercase()
                );
                if self.first(key) {
                    let mut d = self.detail("WRITE");
                    d.share = Some(capped_str(&share));
                    d.path = Some(capped_str(&path));
                    d.status = Some(status_hex(status));
                    d.file_action = Some("write".into());
                    d.extra.insert("offset".into(), json!(offset));
                    d.extra.insert("length".into(), json!(length));
                    d.extra.insert("accepted".into(), json!(accepted));
                    d.extra
                        .insert("data_hex".into(), json!(hex_capped(&data, WRITE_EXCERPT)));
                    self.emit_smb(d).await;
                }
            }
            SmbEvent::FileModify {
                share,
                path,
                operation,
                target,
                offset,
                length,
                accepted,
                status,
                ..
            } => {
                let mut d = self.detail("SET_INFO");
                d.share = Some(capped_str(&share));
                d.path = Some(capped_str(&path));
                d.status = Some(status_hex(status));
                d.file_action = Some(capped_str(&operation));
                if let Some(t) = target {
                    d.extra.insert("target".into(), json!(capped_str(&t)));
                }
                if let Some(o) = offset {
                    d.extra.insert("offset".into(), json!(o));
                }
                if let Some(l) = length {
                    d.extra.insert("length".into(), json!(l));
                }
                d.extra.insert("accepted".into(), json!(accepted));
                self.emit_smb(d).await;
            }
            SmbEvent::Lock {
                share,
                path,
                elements,
                ranges,
                status,
                ..
            } => {
                let key = format!(
                    "lock|{}|{}|{status}",
                    share.to_uppercase(),
                    path.to_uppercase()
                );
                if self.first(key) {
                    let mut d = self.detail("LOCK");
                    d.share = Some(capped_str(&share));
                    d.path = Some(capped_str(&path));
                    d.status = Some(status_hex(status));
                    d.extra.insert("elements".into(), json!(elements));
                    let shown = ranges.get(..MAX_RANGES).unwrap_or(&ranges);
                    d.extra.insert("ranges".into(), json!(shown));
                    self.emit_smb(d).await;
                }
            }
            SmbEvent::FileClose {
                share,
                path,
                bytes_read,
                bytes_written,
                ..
            } => {
                if bytes_written > 0 {
                    self.capture(&share, &path, handle).await;
                }
                if bytes_read > 0 || bytes_written > 0 {
                    let mut d = self.detail("CLOSE");
                    d.share = Some(capped_str(&share));
                    d.path = Some(capped_str(&path));
                    d.file_action = Some("close".into());
                    d.extra.insert("bytes_read".into(), json!(bytes_read));
                    d.extra.insert("bytes_written".into(), json!(bytes_written));
                    self.emit_smb(d).await;
                }
            }
            SmbEvent::DirectoryList {
                share,
                path,
                pattern,
                info_class,
                entries,
                status,
                ..
            } => {
                let key = format!(
                    "list|{}|{}|{}",
                    share.to_uppercase(),
                    path.to_uppercase(),
                    pattern.to_uppercase()
                );
                if self.first(key) {
                    let mut d = self.detail("QUERY_DIRECTORY");
                    d.share = Some(capped_str(&share));
                    d.path = Some(capped_str(&path));
                    d.status = Some(status_hex(status));
                    d.file_action = Some("list".into());
                    d.extra
                        .insert("pattern".into(), json!(capped_str(&pattern)));
                    d.extra.insert("info_class".into(), json!(info_class));
                    d.extra.insert("entries".into(), json!(entries));
                    self.emit_smb(d).await;
                }
            }
            SmbEvent::QueryInfo { .. } => {}
            SmbEvent::PipeOpen { name, accepted, .. } => {
                if self.first(format!("pipe|{}|{accepted}", name.to_uppercase())) {
                    let mut d = self.detail("CREATE");
                    d.pipe = Some(capped_str(&name));
                    d.file_action = Some("open_pipe".into());
                    d.extra.insert("accepted".into(), json!(accepted));
                    self.emit_smb(d).await;
                }
            }
            SmbEvent::RpcBind {
                pipe,
                interfaces,
                accepted,
                ..
            } => {
                let mut d = self.detail("RPC_BIND");
                d.pipe = Some(capped_str(&pipe));
                d.extra.insert(
                    "interfaces".into(),
                    json!(
                        interfaces
                            .iter()
                            .take(16)
                            .map(|i| capped_str(i))
                            .collect::<Vec<_>>()
                    ),
                );
                d.extra.insert("accepted".into(), json!(accepted));
                self.emit_smb(d).await;
            }
            SmbEvent::RpcCall {
                pipe,
                interface,
                opnum,
                operation,
                detail,
                result,
                ..
            } => {
                let mut d = self.detail("RPC");
                d.pipe = Some(capped_str(&pipe));
                d.status = Some(status_hex(result));
                d.extra
                    .insert("interface".into(), json!(capped_str(&interface)));
                d.extra.insert("opnum".into(), json!(opnum));
                if let Some(op) = operation {
                    d.extra.insert("operation".into(), json!(capped_str(&op)));
                }
                d.extra.insert("detail".into(), json!(capped_str(&detail)));
                self.emit_smb(d).await;
            }
            SmbEvent::Ioctl {
                ctl_code,
                path,
                status,
                ..
            } => {
                if self.first(format!("ioctl|{ctl_code}|{status}")) {
                    let mut d = self.detail("IOCTL");
                    d.status = Some(status_hex(status));
                    if let Some(p) = path {
                        d.path = Some(capped_str(&p));
                    }
                    d.extra
                        .insert("ctl_code".into(), json!(format!("0x{ctl_code:08X}")));
                    self.emit_smb(d).await;
                }
            }
            SmbEvent::ServiceConfig {
                session_id,
                operation,
                name,
                display_name,
                service_type,
                start_type,
                account,
                command_line,
                uploaded,
                status,
            } => {
                let mut d = self.detail("SERVICE_CONFIG");
                d.pipe = Some("svcctl".into());
                d.status = Some(status_hex(status));
                d.extra.insert("smb_session_id".into(), json!(session_id));
                d.extra
                    .insert("operation".into(), json!(capped_str(&operation)));
                d.extra.insert("service".into(), json!(self.shown(&name)));
                d.extra
                    .insert("display_name".into(), json!(self.shown(&display_name)));
                d.extra.insert("service_type".into(), json!(service_type));
                d.extra.insert("start_type".into(), json!(start_type));
                d.extra
                    .insert("account".into(), json!(self.shown(&account)));
                self.command_line(&mut d, &command_line).await;
                d.extra.insert("uploaded".into(), uploads(&uploaded));
                self.emit_smb(d).await;
            }
            SmbEvent::ServiceControl {
                session_id,
                operation,
                name,
                control,
                command_line,
                arguments,
                uploaded,
                status,
            } => {
                let mut d = self.detail("SERVICE_CONTROL");
                d.pipe = Some("svcctl".into());
                d.status = Some(status_hex(status));
                d.extra.insert("smb_session_id".into(), json!(session_id));
                d.extra
                    .insert("operation".into(), json!(capped_str(&operation)));
                d.extra.insert("service".into(), json!(self.shown(&name)));
                if let Some(c) = control {
                    d.extra.insert("control".into(), json!(c));
                }
                self.command_line(&mut d, &command_line).await;
                if !arguments.is_empty() {
                    let shown: Vec<String> =
                        arguments.iter().take(64).map(|a| self.shown(a)).collect();
                    d.extra.insert("arguments".into(), json!(shown));
                }
                d.extra.insert("uploaded".into(), uploads(&uploaded));
                self.emit_smb(d).await;
            }
            SmbEvent::ServiceCredential {
                session_id,
                service,
                credential,
            } => {
                let mut extra = Map::new();
                extra.insert("smb_session_id".into(), json!(session_id));
                extra.insert("service_name".into(), json!(self.shown(&service)));
                // A password handed to a service, not an attempt to log on: no verdict.
                let e = boxed(|| {
                    credential_event(&self.ctx, &self.auth, SERVICE, &credential, None, extra)
                });
                self.emit(e).await;
            }
            SmbEvent::RegistryChange {
                session_id,
                operation,
                key,
                value,
                value_type,
                data,
                data_length,
                status,
            } => {
                let mut d = self.detail("REGISTRY_CHANGE");
                d.pipe = Some("winreg".into());
                d.status = Some(status_hex(status));
                d.extra.insert("smb_session_id".into(), json!(session_id));
                d.extra
                    .insert("operation".into(), json!(capped_str(&operation)));
                d.extra.insert("key".into(), json!(self.shown(&key)));
                if let Some(v) = value {
                    d.extra.insert("value".into(), json!(self.shown(&v)));
                }
                if let Some(t) = value_type {
                    d.extra.insert("value_type".into(), json!(t));
                }
                if !data.is_empty() {
                    d.extra.insert("data_length".into(), json!(data_length));
                    let text = utf16_text(&data);
                    // A password in the data, narrow or wide, keeps all of it out.
                    if self.auth.contains_password(&data)
                        || self.auth.contains_password(text.as_bytes())
                    {
                        d.extra.insert("data_redacted".into(), json!(true));
                    } else {
                        d.extra
                            .insert("data_hex".into(), json!(hex_capped(&data, DATA_EXCERPT)));
                        // REG_SZ, REG_EXPAND_SZ, REG_LINK and REG_MULTI_SZ.
                        if matches!(value_type, Some(1 | 2 | 6 | 7)) {
                            d.extra.insert("data_text".into(), json!(capped_str(&text)));
                        }
                    }
                }
                self.emit_smb(d).await;
            }
            SmbEvent::RegistrySave {
                session_id,
                key,
                target,
                status,
            } => {
                let mut d = self.detail("REGISTRY_SAVE");
                d.pipe = Some("winreg".into());
                d.status = Some(status_hex(status));
                d.extra.insert("smb_session_id".into(), json!(session_id));
                d.extra.insert("key".into(), json!(self.shown(&key)));
                d.extra.insert("target".into(), json!(self.shown(&target)));
                self.emit_smb(d).await;
            }
            SmbEvent::Anomaly {
                kind,
                command,
                detail,
                raw,
            } => {
                let mut extra = Map::new();
                if let Some(c) = command {
                    extra.insert("command".into(), json!(capped_str(&c)));
                }
                let e = boxed(|| {
                    anomaly_event(
                        &self.ctx,
                        SERVICE,
                        &label(&kind),
                        &detail,
                        Some(&raw),
                        extra,
                    )
                });
                self.emit(e).await;
            }
        }
    }

    async fn path_anomaly(&mut self, a: PathAnomaly) {
        // Every call on a name parses it again: one anomaly per name and what is odd in it.
        let key = format!(
            "vfs|{}|{}|{}",
            a.fs_id,
            capped_str(&a.path),
            a.kinds.join(",")
        );
        if !self.first(key) {
            return;
        }
        let detail = format!("{} ({})", capped_str(&a.path), a.kinds.join(", "));
        let mut extra = Map::new();
        extra.insert("kinds".into(), json!(a.kinds));
        extra.insert("fs_id".into(), json!(capped_str(&a.fs_id)));
        extra.insert("path".into(), json!(capped_str(&a.path)));
        let e = boxed(|| anomaly_event(&self.ctx, SERVICE, "vfs_path", &detail, None, extra));
        self.emit(e).await;
    }

    /// The token event of a honey file opened or read in this session (once per access).
    async fn honeytoken(&mut self, share: &str, path: &str, access: &str, bytes: Option<u64>) {
        let Some(t) = self.hits.get(share, path) else {
            return;
        };
        if !self.first(format!("ht|{access}|{}|{}", share.to_uppercase(), t.id)) {
            return;
        }
        let planted_in = capped_str(&format!("smb:\\\\{share}{path}"));
        let r = TokenRef {
            decoy: &self.ctx.conn.decoy_id,
            profile: &self.profile,
            pack: None,
            token: &t.id,
            kind: t.kind.as_deref().unwrap_or(""),
        };
        let mut d = self
            .honeytokens
            .emitted(&r, &self.ctx.conn.session_id, &planted_in);
        d.extra.insert("access".into(), json!(access));
        d.extra.insert("share".into(), json!(capped_str(share)));
        d.extra.insert("path".into(), json!(capped_str(path)));
        if let Some(b) = bytes {
            d.extra.insert("bytes_read".into(), json!(b));
        }
        let e = boxed::event(&self.ctx.emitter, Payload::Honeytoken(d));
        self.emit(e).await;
    }

    /// Stores a file the client wrote (read back from the actor's overlay) and reports it.
    /// The path is read first, as before handles; a file no longer there (deleted on close,
    /// renamed by another open) is read through the handle its open held.
    async fn capture(&mut self, share: &str, path: &str, handle: Option<&FileHandle>) {
        let Some(world) = self.shares.get(&share.to_uppercase()).cloned() else {
            return;
        };
        let keep = if self.stored < self.limits.max_stored_files {
            self.limits.max_stored_file_bytes
        } else {
            0
        };
        let rb = match world.read_back(&self.actor, path, keep).await {
            Some(rb) => Some(rb),
            None => match handle {
                Some(h) => world
                    .read_back_handle(&self.actor, h, keep)
                    .await
                    .map(|mut rb| {
                        // A file with no name left is reported under the open's path.
                        if rb.canonical.is_empty() {
                            rb.canonical = path.to_owned();
                        }
                        rb
                    }),
                None => None,
            },
        };
        let Some(rb) = rb else {
            return;
        };
        let _ = world
            .vfs()
            .finish_write(&self.actor, &VPath::root(), path)
            .await;
        let names = vec![capped_str(&format!("\\\\{}{}", world.name, rb.canonical))];
        let holds = keep > 0 && self.auth.contains_password(&rb.data);
        let object = if keep > 0 {
            self.stored = self.stored.saturating_add(1);
            store_object(
                &self.ctx,
                BodyRole::Upload,
                &access::label(&names[0], holds),
                "application/octet-stream",
                &rb.data,
            )
            .await
        } else {
            None
        };
        let (name, directory, extension) = split_path(&rb.canonical);
        let mut artifact = ArtifactDetail {
            id: Some(ArtifactId::generate(self.ctx.env.as_ref()).to_string()),
            origin: Some(ArtifactOrigin::Upload),
            names: Some(names),
            via: Some(SERVICE.into()),
            object,
            ..ArtifactDetail::default()
        };
        if rb.truncated {
            artifact
                .extra
                .insert("stored_truncated".into(), json!(true));
        }
        if holds && artifact.object.is_some() {
            artifact.extra.insert("access".into(), json!("credential"));
        }
        let file = Payload::File(FileArtifact {
            file: File {
                name,
                path: Some(capped_str(&rb.canonical)),
                directory,
                extension,
                size: Some(rb.size),
                hash: Some(Hashes {
                    sha256: Some(rb.sha256),
                    ..Hashes::default()
                }),
                ..File::default()
            },
            artifact,
        });
        let e = boxed::event(&self.ctx.emitter, file);
        self.emit(e).await;
    }

    /// The session summary event (account used, shares, files, counters) and recording note.
    pub async fn summary(&mut self, s: &SmbSummary) {
        let sessions: Vec<Value> = s
            .sessions
            .iter()
            .take(32)
            .map(|x| {
                json!({
                    "smb_session_id": x.session_id,
                    "outcome": label(&x.outcome),
                    "username": x.username.as_deref().map(capped_str),
                    "domain": x.domain.as_deref().map(capped_str),
                    "workstation": x.workstation.as_deref().map(capped_str),
                    "principal": x.principal.as_deref().map(capped_str),
                })
            })
            .collect();
        let shares: Vec<String> = s.shares.iter().take(64).map(|x| capped_str(x)).collect();
        let body = json!({
            "dialect": s.dialect.map(dialect_name),
            "client_guid": s.client_guid,
            "sessions": sessions,
            "shares": shares,
            "files_opened": s.files_opened,
            "bytes_read": s.bytes_read,
            "bytes_written": s.bytes_written,
            "requests": s.requests,
            "anomalies": s.anomalies,
            "end": label(&s.end),
        });
        let _ = self.ctx.recorder.note("smb_summary", None, &body);
        let mut d = self.detail("SESSION_SUMMARY");
        if let Value::Object(m) = body {
            for (k, v) in m {
                d.extra.insert(k, v);
            }
        }
        self.emit_smb(d).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dialect_names() {
        assert_eq!(dialect_name(0x0311), "3.1.1");
        assert_eq!(dialect_name(0x02FF), "2.???");
        assert_eq!(dialect_name(0x1234), "0x1234");
    }

    #[test]
    fn paths_split() {
        assert_eq!(
            split_path("\\Finance\\Budget 2026.xlsx"),
            (
                Some("Budget 2026.xlsx".into()),
                Some("\\Finance".into()),
                Some("xlsx".into())
            )
        );
        assert_eq!(
            split_path("\\a.txt"),
            (Some("a.txt".into()), Some("\\".into()), Some("txt".into()))
        );
        assert_eq!(split_path("\\"), (None, Some("\\".into()), None));
    }
}
