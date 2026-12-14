//! The connection engine: framing, compound handling, credits, signing and dispatch.

mod file;
mod ioctl;
pub(crate) mod path;
mod session;
mod smb1;

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{ConnInfo, Env, Io, TokenExchange};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::crypto::{self, SigningKey};
use crate::events::{
    AnomalyKind, EndReason, SessionKind, SessionPrincipal, SmbEvent, SmbHandler, SmbSummary,
};
use crate::fs::{FileMeta, FsError, SmbFilesystem, SmbPath};
use crate::persona::{DialectPersona, PersonaError, ShareKind, SmbPersona};
use crate::rpc::RpcPipe;
use crate::smb2::{self, FileId, HEADER_LEN, Header, cmd, flags};

/// Protocol-mandated status codes (not persona choices).
pub(crate) mod nt {
    pub(crate) const SUCCESS: u32 = 0x0000_0000;
    pub(crate) const PENDING: u32 = 0x0000_0103;
    pub(crate) const NOTIFY_CLEANUP: u32 = 0x0000_010B;
    pub(crate) const BUFFER_OVERFLOW: u32 = 0x8000_0005;
    pub(crate) const MORE_PROCESSING_REQUIRED: u32 = 0xC000_0016;
    pub(crate) const CANCELLED: u32 = 0xC000_0120;
}

/// Failure that ends [`serve_connection`] without a summary.
#[derive(Debug, thiserror::Error)]
pub enum SmbError {
    /// Transport failure other than the peer closing.
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    /// The persona cannot be served.
    #[error(transparent)]
    Persona(#[from] PersonaError),
}

/// Serves one SMB connection until the client leaves, a limit is reached, or the persona's
/// server would close it.
///
/// The stream may start with a NetBIOS session request (port 139 style) or directly with SMB
/// (port 445). Only time limits use the Tokio clock; protocol times come from `env`.
pub async fn serve_connection(
    mut io: impl Io,
    conn: ConnInfo,
    persona: Arc<SmbPersona>,
    handler: Arc<dyn SmbHandler>,
    env: Arc<dyn Env>,
) -> Result<SmbSummary, SmbError> {
    persona.validate()?;
    let limits = persona.limits;
    let mut c = Conn::new(persona, handler, env, conn);
    let lifetime = Duration::from_secs(limits.max_connection_secs);
    let idle = Duration::from_secs(limits.idle_timeout_secs);
    let start = tokio::time::Instant::now();
    let end = loop {
        let left = lifetime.saturating_sub(start.elapsed());
        if left.is_zero() {
            break EndReason::LifetimeExceeded;
        }
        let wait = idle.min(left);
        let frame =
            match tokio::time::timeout(wait, read_frame(&mut io, limits.max_frame_bytes)).await {
                Err(_) if idle <= left => break EndReason::IdleTimeout,
                Err(_) => break EndReason::LifetimeExceeded,
                Ok(Err(e)) if is_disconnect(&e) => break EndReason::ClientClosed,
                Ok(Err(e)) => return Err(e.into()),
                Ok(Ok(f)) => f,
            };
        let outcome = c.handle_frame(frame).await;
        let mut write_failed = false;
        for (kind, payload) in &outcome.frames {
            if let Err(e) = write_frame(&mut io, *kind, payload).await {
                if is_disconnect(&e) {
                    write_failed = true;
                    break;
                }
                return Err(e.into());
            }
        }
        if write_failed {
            break EndReason::ClientClosed;
        }
        if let Some(reason) = outcome.close {
            break reason;
        }
        if c.summary.requests >= limits.max_requests {
            break EndReason::RequestLimit;
        }
    };
    let _ = io.flush().await;
    let _ = io.shutdown().await;
    c.summary.end = end;
    Ok(c.summary)
}

fn is_disconnect(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected
    )
}

/// One transport frame.
pub(crate) enum Frame {
    /// Session message (type 0x00): SMB payload.
    Session(Vec<u8>),
    /// NetBIOS session request (type 0x81).
    SessionRequest(Vec<u8>),
    /// NetBIOS keep-alive (type 0x85).
    Keepalive,
    /// Declared length over the limit.
    TooLarge(u32),
    /// Unknown message type.
    BadType(u8),
}

async fn read_frame(io: &mut (impl Io + ?Sized), max: u32) -> io::Result<Frame> {
    let mut h = [0u8; 4];
    io.read_exact(&mut h).await?;
    let len = u32::from_be_bytes([0, h[1], h[2], h[3]]);
    match h[0] {
        0x00 | 0x81 | 0x85 => {
            if len > max {
                return Ok(Frame::TooLarge(len));
            }
            // Grow as bytes arrive instead of trusting the declared length up front.
            let mut buf = Vec::with_capacity(len.min(64 * 1024) as usize);
            let n = (&mut *io)
                .take(u64::from(len))
                .read_to_end(&mut buf)
                .await?;
            if n != len as usize {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            Ok(match h[0] {
                0x00 => Frame::Session(buf),
                0x81 => Frame::SessionRequest(buf),
                _ => Frame::Keepalive,
            })
        }
        t => Ok(Frame::BadType(t)),
    }
}

async fn write_frame(io: &mut (impl Io + ?Sized), kind: u8, payload: &[u8]) -> io::Result<()> {
    let len = u32::try_from(payload.len())
        .unwrap_or(u32::MAX)
        .min(0x00FF_FFFF);
    let l = len.to_be_bytes();
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&[kind, l[1], l[2], l[3]]);
    out.extend_from_slice(payload);
    io.write_all(&out).await?;
    io.flush().await
}

/// What to send after a frame, and whether to close.
#[derive(Default)]
pub(crate) struct FrameOutcome {
    pub(crate) frames: Vec<(u8, Vec<u8>)>,
    pub(crate) close: Option<EndReason>,
}

impl FrameOutcome {
    fn close(detail: impl Into<String>) -> Self {
        Self {
            frames: Vec::new(),
            close: Some(EndReason::ServerClosed {
                detail: detail.into(),
            }),
        }
    }
}

/// Values negotiated on the connection.
#[derive(Clone, Debug)]
pub(crate) struct Negotiated {
    pub(crate) dialect: u16,
    pub(crate) entry: DialectPersona,
    pub(crate) client_dialects: Vec<u16>,
    pub(crate) client_guid: [u8; 16],
    pub(crate) client_security_mode: u16,
    pub(crate) client_capabilities: u32,
    /// Signing algorithm from `SMB2_SIGNING_CAPABILITIES`, if negotiated.
    pub(crate) signing_algo: Option<u16>,
}

pub(crate) struct Tree {
    pub(crate) share_index: usize,
    pub(crate) share_name: String,
    pub(crate) kind: ShareKind,
    pub(crate) maximal_access: u32,
    pub(crate) fs: Option<Arc<dyn SmbFilesystem>>,
}

pub(crate) struct Session {
    pub(crate) valid: bool,
    pub(crate) kind: SessionKind,
    pub(crate) principal: SessionPrincipal,
    pub(crate) signing_key: Option<SigningKey>,
    pub(crate) signing_required: bool,
    pub(crate) preauth: [u8; 64],
    pub(crate) exchange: Option<Box<dyn TokenExchange>>,
    pub(crate) mechanism: &'static str,
    pub(crate) legs: u32,
    pub(crate) trees: HashMap<u32, Tree>,
}

pub(crate) struct Enumeration {
    pub(crate) entries: Vec<(String, FileMeta)>,
    pub(crate) cursor: usize,
    pub(crate) returned_any: bool,
}

pub(crate) enum Target {
    File {
        path: SmbPath,
        meta: FileMeta,
        fs: Arc<dyn SmbFilesystem>,
        enumeration: Option<Enumeration>,
    },
    Pipe {
        name: String,
        rpc: Box<RpcPipe>,
    },
}

pub(crate) struct Open {
    pub(crate) file_id: FileId,
    pub(crate) session_id: u64,
    pub(crate) tree_id: u32,
    pub(crate) share_name: String,
    pub(crate) share_index: usize,
    pub(crate) granted: u32,
    pub(crate) target: Target,
    pub(crate) bytes_read: u64,
    pub(crate) bytes_written: u64,
    pub(crate) delete_on_close: bool,
}

pub(crate) struct PendingNotify {
    pub(crate) message_id: u64,
    pub(crate) async_id: u64,
    pub(crate) session_id: u64,
    pub(crate) volatile: u64,
}

#[derive(Default)]
pub(crate) struct Counters {
    pub(crate) session: u64,
    pub(crate) tree: u64,
    pub(crate) persistent: u64,
    pub(crate) volatile: u64,
    pub(crate) assoc: u64,
    pub(crate) async_id: u64,
}

/// One request of a (possibly compound) frame, with chain-resolved identifiers.
pub(crate) struct Request<'a> {
    pub(crate) hdr: Header,
    pub(crate) msg: &'a [u8],
    pub(crate) session_id: u64,
    pub(crate) tree_id: u32,
    /// `FileId` of the previous response in a related chain.
    pub(crate) chain_file: Option<FileId>,
}

impl Request<'_> {
    pub(crate) fn signed(&self) -> bool {
        self.hdr.flags & flags::SIGNED != 0
    }

    /// Resolves a request `FileId`, substituting the chain's for the all-ones value.
    pub(crate) fn file_id(&self, id: FileId) -> FileId {
        if id == FileId::ANY {
            self.chain_file.unwrap_or(id)
        } else {
            id
        }
    }
}

/// A handler's answer to one request.
pub(crate) struct Reply {
    pub(crate) status: u32,
    pub(crate) body: Vec<u8>,
    pub(crate) session_id: Option<u64>,
    pub(crate) tree_id: Option<u32>,
    pub(crate) file_id: Option<FileId>,
    pub(crate) sign: Option<SigningKey>,
    /// Do not apply the default response signing.
    pub(crate) no_sign: bool,
    /// Hash this response into the session's pre-authentication hash.
    pub(crate) preauth_session: Option<u64>,
    /// Hash this response into the connection's pre-authentication hash.
    pub(crate) preauth_connection: bool,
    pub(crate) close: Option<EndReason>,
    /// Send nothing (`CANCEL`).
    pub(crate) suppress: bool,
    /// Interim asynchronous response with this `AsyncId`.
    pub(crate) async_id: Option<u64>,
    /// Credit grant override.
    pub(crate) credits: Option<u16>,
}

impl Reply {
    pub(crate) fn ok(body: Vec<u8>) -> Self {
        Self::with_status(nt::SUCCESS, body)
    }

    pub(crate) fn with_status(status: u32, body: Vec<u8>) -> Self {
        Self {
            status,
            body,
            session_id: None,
            tree_id: None,
            file_id: None,
            sign: None,
            no_sign: false,
            preauth_session: None,
            preauth_connection: false,
            close: None,
            suppress: false,
            async_id: None,
            credits: None,
        }
    }

    pub(crate) fn err(status: u32) -> Self {
        Self::with_status(status, smb2::error_body(&[]))
    }

    pub(crate) fn close(status: u32, detail: impl Into<String>) -> Self {
        let mut r = Self::err(status);
        r.close = Some(EndReason::ServerClosed {
            detail: detail.into(),
        });
        r.suppress = true;
        r
    }
}

fn is_error(status: u32) -> bool {
    status >> 30 == 3
}

/// A built response message waiting for compound assembly.
struct Built {
    bytes: Vec<u8>,
    sign: Option<SigningKey>,
    preauth_session: Option<u64>,
    preauth_connection: bool,
}

pub(crate) struct Conn {
    pub(crate) persona: Arc<SmbPersona>,
    pub(crate) handler: Arc<dyn SmbHandler>,
    pub(crate) env: Arc<dyn Env>,
    pub(crate) conn: ConnInfo,
    pub(crate) summary: SmbSummary,
    pub(crate) first_frame: bool,
    /// SMB1 negotiate answered with the 0x02FF upgrade.
    pub(crate) smb1_upgraded: bool,
    /// SMB1 legacy dialect negotiated.
    pub(crate) smb1_legacy: Option<smb1::LegacyState>,
    pub(crate) neg: Option<Negotiated>,
    pub(crate) preauth: [u8; 64],
    pub(crate) sessions: HashMap<u64, Session>,
    pub(crate) opens: HashMap<u64, Open>,
    pub(crate) notifies: Vec<PendingNotify>,
    pub(crate) counters: Counters,
    pub(crate) outstanding: u32,
    /// Messages to send before the current frame's responses (asynchronous completions).
    pub(crate) async_out: Vec<Vec<u8>>,
}

impl Conn {
    fn new(
        persona: Arc<SmbPersona>,
        handler: Arc<dyn SmbHandler>,
        env: Arc<dyn Env>,
        conn: ConnInfo,
    ) -> Self {
        Self {
            persona,
            handler,
            env,
            conn,
            summary: SmbSummary::default(),
            first_frame: true,
            smb1_upgraded: false,
            smb1_legacy: None,
            neg: None,
            preauth: [0u8; 64],
            sessions: HashMap::new(),
            opens: HashMap::new(),
            notifies: Vec::new(),
            counters: Counters::default(),
            outstanding: 1,
            async_out: Vec::new(),
        }
    }

    pub(crate) fn emit(&mut self, event: SmbEvent) {
        if matches!(event, SmbEvent::Anomaly { .. }) {
            self.summary.anomalies = self.summary.anomalies.saturating_add(1);
        }
        self.handler.event(&self.conn, event);
    }

    pub(crate) fn anomaly(
        &mut self,
        kind: AnomalyKind,
        command: Option<u16>,
        detail: impl Into<String>,
        raw: &[u8],
    ) {
        let max = self.persona.limits.max_event_bytes as usize;
        let raw = raw.get(..raw.len().min(max)).unwrap_or(&[]).to_vec();
        self.emit(SmbEvent::Anomaly {
            kind,
            command: command.map(|c| smb2::command_name(c).to_owned()),
            detail: detail.into(),
            raw,
        });
    }

    pub(crate) fn bounded(&self, raw: &[u8]) -> Vec<u8> {
        let max = self.persona.limits.max_event_bytes as usize;
        raw.get(..raw.len().min(max)).unwrap_or(&[]).to_vec()
    }

    pub(crate) fn random_u64(&self) -> u64 {
        u64::from_le_bytes(rsh_base::random_array::<8>(&*self.env))
    }

    /// Current FILETIME of the persona's clock.
    pub(crate) fn now_filetime(&self) -> u64 {
        crate::wire::filetime(crate::wire::offset_time(
            self.env.now(),
            self.persona.identity.clock_offset_secs,
        ))
    }

    /// Maps a filesystem error to the persona's status.
    pub(crate) fn fs_status(&self, e: &FsError) -> u32 {
        let s = &self.persona.status;
        match e {
            FsError::NotFound => s.object_name_not_found,
            FsError::PathNotFound => s.object_path_not_found,
            FsError::NotADirectory => s.not_a_directory,
            FsError::IsADirectory => s.file_is_a_directory,
            FsError::AlreadyExists => s.object_name_collision,
            FsError::NotEmpty => s.directory_not_empty,
            FsError::AccessDenied => s.access_denied,
            FsError::ReadOnly => s.write_refused,
            FsError::NoSpace => s.disk_full,
            FsError::Other(_) => s.unexpected_io_error,
        }
    }

    /// Key to sign a response with, for a request on `session_id`.
    pub(crate) fn response_key(&self, session_id: u64, request_signed: bool) -> Option<SigningKey> {
        let s = self.sessions.get(&session_id)?;
        if !s.valid || s.kind != SessionKind::Authenticated {
            return None;
        }
        let key = s.signing_key.as_ref()?;
        (s.signing_required || request_signed).then(|| key.clone())
    }

    fn grant(&mut self, hdr: &Header) -> u16 {
        let c = self.persona.credits;
        let charge = u32::from(hdr.credit_charge.max(1));
        self.outstanding = self.outstanding.saturating_sub(charge);
        let want = u32::from(
            hdr.credits
                .max(c.min_grant)
                .min(c.max_grant.max(c.min_grant)),
        );
        let room = c.max_outstanding.saturating_sub(self.outstanding);
        let mut g = want.min(room);
        if g == 0 && self.outstanding == 0 {
            g = 1;
        }
        self.outstanding = self.outstanding.saturating_add(g);
        u16::try_from(g).unwrap_or(u16::MAX)
    }

    pub(crate) async fn handle_frame(&mut self, frame: Frame) -> FrameOutcome {
        let first = std::mem::replace(&mut self.first_frame, false);
        match frame {
            Frame::TooLarge(n) => {
                self.anomaly(
                    AnomalyKind::FrameTooLarge,
                    None,
                    format!("declared length {n}"),
                    &[],
                );
                FrameOutcome::close("frame too large")
            }
            Frame::BadType(t) => {
                self.anomaly(
                    AnomalyKind::BadTransportType,
                    None,
                    format!("message type {t:#04x}"),
                    &[t],
                );
                FrameOutcome::close("bad transport message type")
            }
            Frame::Keepalive => FrameOutcome::default(),
            Frame::SessionRequest(p) => {
                if first {
                    self.first_frame = true;
                    self.netbios_session_request(&p)
                } else {
                    self.anomaly(
                        AnomalyKind::BadTransportType,
                        None,
                        "NetBIOS session request after session start",
                        &p,
                    );
                    FrameOutcome::close("unexpected session request")
                }
            }
            Frame::Session(p) => self.handle_payload(&p).await,
        }
    }

    async fn handle_payload(&mut self, p: &[u8]) -> FrameOutcome {
        let proto: [u8; 4] = match p.get(..4) {
            Some(s) => [s[0], s[1], s[2], s[3]],
            None => {
                self.anomaly(AnomalyKind::UnknownProtocol, None, "short payload", p);
                return FrameOutcome::close("short payload");
            }
        };
        match proto {
            smb2::PROTO_SMB2 => self.handle_smb2(p).await,
            smb2::PROTO_SMB1 => self.handle_smb1(p).await,
            smb2::PROTO_TRANSFORM => {
                self.anomaly(AnomalyKind::EncryptedMessage, None, "transform header", p);
                FrameOutcome::close("encrypted message not supported")
            }
            smb2::PROTO_COMPRESSED => {
                self.anomaly(
                    AnomalyKind::CompressedMessage,
                    None,
                    "compression header",
                    p,
                );
                FrameOutcome::close("compressed message not supported")
            }
            _ => {
                self.anomaly(AnomalyKind::UnknownProtocol, None, "unknown protocol id", p);
                FrameOutcome::close("unknown protocol")
            }
        }
    }

    async fn handle_smb2(&mut self, payload: &[u8]) -> FrameOutcome {
        let max_compound = self.persona.limits.max_compound;
        let mut built: Vec<Built> = Vec::new();
        let mut close = None;
        let mut pos = 0usize;
        let mut index = 0u32;
        let mut chain_session = 0u64;
        let mut chain_tree = 0u32;
        let mut chain_file: Option<FileId> = None;
        let mut chain_status = nt::SUCCESS;
        loop {
            if index >= max_compound {
                self.anomaly(
                    AnomalyKind::LimitReached,
                    None,
                    "compound longer than limit",
                    &[],
                );
                break;
            }
            let Some(rest) = payload.get(pos..) else {
                break;
            };
            let Some(hdr) = Header::parse(rest) else {
                self.anomaly(AnomalyKind::MalformedHeader, None, "bad SMB2 header", rest);
                close = Some(EndReason::ServerClosed {
                    detail: "malformed header".into(),
                });
                break;
            };
            let len = if hdr.next_command == 0 {
                rest.len()
            } else {
                let n = hdr.next_command as usize;
                if n < HEADER_LEN || n > rest.len() || !n.is_multiple_of(8) {
                    self.anomaly(
                        AnomalyKind::MalformedHeader,
                        Some(hdr.command),
                        format!("bad NextCommand {n}"),
                        rest,
                    );
                    close = Some(EndReason::ServerClosed {
                        detail: "malformed compound".into(),
                    });
                    break;
                }
                n
            };
            let msg = rest.get(..len).unwrap_or(rest);
            self.summary.requests = self.summary.requests.saturating_add(1);
            let related = index > 0 && hdr.flags & flags::RELATED != 0;
            let req = Request {
                session_id: if related {
                    chain_session
                } else {
                    hdr.session_id
                },
                tree_id: if related { chain_tree } else { hdr.tree_id },
                chain_file: if related { chain_file } else { None },
                hdr,
                msg,
            };
            let reply = if related && is_error(chain_status) {
                let mut r = Reply::err(chain_status);
                r.sign = self.response_key(req.session_id, req.signed());
                r
            } else {
                self.dispatch(&req).await
            };
            chain_session = reply.session_id.unwrap_or(req.session_id);
            chain_tree = reply.tree_id.unwrap_or(req.tree_id);
            if reply.file_id.is_some() {
                chain_file = reply.file_id;
            } else if !related {
                chain_file = None;
            }
            chain_status = reply.status;
            let next = req.hdr.next_command;
            if reply.close.is_some() {
                close = reply.close.clone();
            }
            if !reply.suppress {
                let b = self.build(&req, related, reply);
                built.push(b);
            }
            if close.is_some() || next == 0 {
                break;
            }
            pos = pos.saturating_add(len);
            index += 1;
        }
        let mut out = FrameOutcome {
            frames: self.async_out.drain(..).map(|m| (0u8, m)).collect(),
            close,
        };
        if let Some(frame) = self.assemble(built) {
            out.frames.push((0, frame));
        }
        out
    }

    fn build(&mut self, req: &Request<'_>, related: bool, reply: Reply) -> Built {
        let credits = match reply.credits {
            Some(c) => c,
            None => self.grant(&req.hdr),
        };
        let mut f = flags::SERVER_TO_REDIR;
        if related {
            f |= flags::RELATED;
        }
        if reply.async_id.is_some() {
            f |= flags::ASYNC;
        }
        let h = Header {
            credit_charge: req.hdr.credit_charge,
            status: reply.status,
            command: req.hdr.command,
            credits,
            flags: f,
            next_command: 0,
            message_id: req.hdr.message_id,
            async_id: reply.async_id.unwrap_or(0),
            process_id: req.hdr.process_id,
            tree_id: reply.tree_id.unwrap_or(req.tree_id),
            session_id: reply.session_id.unwrap_or(req.session_id),
            signature: [0; 16],
        };
        let mut bytes = Vec::with_capacity(HEADER_LEN + reply.body.len());
        h.encode(&mut bytes);
        bytes.extend_from_slice(&reply.body);
        Built {
            bytes,
            sign: if reply.no_sign { None } else { reply.sign },
            preauth_session: reply.preauth_session,
            preauth_connection: reply.preauth_connection,
        }
    }

    fn assemble(&mut self, mut built: Vec<Built>) -> Option<Vec<u8>> {
        if built.is_empty() {
            return None;
        }
        let n = built.len();
        for (i, b) in built.iter_mut().enumerate() {
            if i + 1 < n {
                while b.bytes.len() % 8 != 0 {
                    b.bytes.push(0);
                }
                let next = u32::try_from(b.bytes.len()).unwrap_or(0);
                crate::wire::patch(&mut b.bytes, 20, &next.to_le_bytes());
            }
            if let Some(k) = &b.sign {
                crypto::sign(k, &mut b.bytes);
            }
        }
        let mut frame = Vec::new();
        for b in built {
            if b.preauth_connection {
                crypto::preauth_update(&mut self.preauth, &b.bytes);
            }
            if let Some(sid) = b.preauth_session
                && let Some(s) = self.sessions.get_mut(&sid)
            {
                crypto::preauth_update(&mut s.preauth, &b.bytes);
            }
            frame.extend_from_slice(&b.bytes);
        }
        Some(frame)
    }

    async fn dispatch(&mut self, req: &Request<'_>) -> Reply {
        let command = req.hdr.command;
        if command == cmd::NEGOTIATE {
            return self.negotiate(req);
        }
        if self.neg.is_none() {
            self.anomaly(
                AnomalyKind::RequestBeforeNegotiate,
                Some(command),
                "request before negotiate",
                req.msg,
            );
            return Reply::close(
                self.persona.status.invalid_parameter,
                "request before negotiate",
            );
        }
        match command {
            cmd::SESSION_SETUP => return self.session_setup(req).await,
            cmd::CANCEL => return self.cancel(req),
            cmd::ECHO => {
                let mut r = Reply::ok(smb2::empty4_body());
                r.sign = self.response_key(req.session_id, req.signed());
                return r;
            }
            _ => {}
        }
        let st = self.persona.status;
        let Some(session) = self.sessions.get(&req.session_id) else {
            self.anomaly(
                AnomalyKind::UnknownHandle,
                Some(command),
                format!("unknown session {:#x}", req.session_id),
                &[],
            );
            return Reply::err(st.user_session_deleted);
        };
        if !session.valid {
            return Reply::err(st.access_denied);
        }
        if let Some(key) = &session.signing_key {
            if req.signed() {
                if !crypto::verify(key, req.msg) {
                    self.anomaly(
                        AnomalyKind::BadSignature,
                        Some(command),
                        "signature mismatch",
                        req.msg,
                    );
                    return Reply::err(st.access_denied);
                }
            } else if session.signing_required {
                self.anomaly(
                    AnomalyKind::UnsignedRequest,
                    Some(command),
                    "unsigned request on a signing session",
                    &[],
                );
                return Reply::err(st.access_denied);
            }
        }
        let sign = self.response_key(req.session_id, req.signed());
        let mut reply = match command {
            cmd::LOGOFF => self.logoff(req),
            cmd::TREE_CONNECT => self.tree_connect(req),
            cmd::OPLOCK_BREAK => Reply::err(st.invalid_oplock_protocol),
            cmd::TREE_DISCONNECT
            | cmd::CREATE
            | cmd::CLOSE
            | cmd::FLUSH
            | cmd::READ
            | cmd::WRITE
            | cmd::LOCK
            | cmd::IOCTL
            | cmd::QUERY_DIRECTORY
            | cmd::CHANGE_NOTIFY
            | cmd::QUERY_INFO
            | cmd::SET_INFO => {
                let has_tree = self
                    .sessions
                    .get(&req.session_id)
                    .is_some_and(|s| s.trees.contains_key(&req.tree_id));
                if !has_tree {
                    self.anomaly(
                        AnomalyKind::UnknownHandle,
                        Some(command),
                        format!("unknown tree {:#x}", req.tree_id),
                        &[],
                    );
                    Reply::err(st.network_name_deleted)
                } else {
                    match command {
                        cmd::TREE_DISCONNECT => self.tree_disconnect(req).await,
                        cmd::CREATE => self.create(req).await,
                        cmd::CLOSE => self.close(req).await,
                        cmd::FLUSH => self.flush(req),
                        cmd::READ => self.read(req).await,
                        cmd::WRITE => self.write(req).await,
                        cmd::LOCK => self.lock(req),
                        cmd::IOCTL => self.ioctl(req),
                        cmd::QUERY_DIRECTORY => self.query_directory(req).await,
                        cmd::CHANGE_NOTIFY => self.change_notify(req),
                        cmd::QUERY_INFO => self.query_info(req).await,
                        _ => self.set_info(req).await,
                    }
                }
            }
            other => {
                self.anomaly(
                    AnomalyKind::UnknownCommand,
                    Some(other),
                    format!("command {other:#06x}"),
                    req.msg,
                );
                Reply::err(st.not_supported)
            }
        };
        if reply.sign.is_none() {
            reply.sign = sign;
        }
        reply
    }

    /// Looks up an open by `FileId` for a request, checking its session and tree.
    pub(crate) fn open_for(&self, req: &Request<'_>, id: FileId) -> Option<u64> {
        let id = req.file_id(id);
        let o = self.opens.get(&id.volatile)?;
        (o.file_id == id && o.session_id == req.session_id && o.tree_id == req.tree_id)
            .then_some(id.volatile)
    }

    pub(crate) fn tree(&self, req: &Request<'_>) -> Option<&Tree> {
        self.sessions.get(&req.session_id)?.trees.get(&req.tree_id)
    }
}
