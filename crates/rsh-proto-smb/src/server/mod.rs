//! The connection engine: framing, compound handling, credits, signing and dispatch.

mod file;
mod fsctl;
mod ioctl;
mod lock;
mod meta;
mod oplock;
pub(crate) use file::map_generic;
pub(crate) use oplock::Durable;
pub(crate) mod path;
mod session;
mod smb1;
mod watch;

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::io;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{ConnInfo, Env, Io, TokenExchange};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};
use tokio::time::Instant;

use crate::crypto::{self, SigningKey};
use crate::events::{
    AnomalyKind, EndReason, SessionKind, SessionPrincipal, SmbEvent, SmbHandler, SmbSummary,
};
use crate::fs::{FileMeta, FsError, OpenId, SmbFilesystem, SmbPath};
use crate::host::{self, MemHost, SmbHost, Upload};
use crate::locks::{LockMember, LockTable};
use crate::notify::{ChangeHub, ChangeMember, Watches};
use crate::persona::{
    CreditScheme, DialectPersona, EncryptionNonce, KeepaliveFirst, OversizedFrame, PersonaError,
    ShareKind, SmbPersona,
};
use crate::rpc::RpcPipe;
use crate::scope::{Delivery, Done, Membership, Notice};
use crate::smb2::{self, FileId, HEADER_LEN, Header, cmd, compress, flags};

/// Protocol-mandated status codes (not persona choices).
pub(crate) mod nt {
    pub(crate) const SUCCESS: u32 = 0x0000_0000;
    pub(crate) const PENDING: u32 = 0x0000_0103;
    pub(crate) const NOTIFY_CLEANUP: u32 = 0x0000_010B;
    pub(crate) const BUFFER_OVERFLOW: u32 = 0x8000_0005;
    pub(crate) const MORE_PROCESSING_REQUIRED: u32 = 0xC000_0016;
    pub(crate) const CANCELLED: u32 = 0xC000_0120;
    pub(crate) const BUFFER_TOO_SMALL: u32 = 0xC000_0023;
    pub(crate) const INVALID_VIEW_SIZE: u32 = 0xC000_001F;
    pub(crate) const IO_REPARSE_TAG_MISMATCH: u32 = 0xC000_0277;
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
    let framing = FrameRules {
        max: limits.max_frame_bytes,
        read_any_type: persona.transport.read_length_before_type,
        drain_oversized: persona.transport.oversized_frame == OversizedFrame::Drain,
        check_protocol_first: persona.transport.check_protocol_first,
    };
    // Declared first, so that it goes last: a connection leaves its scope before the others
    // waiting for it look again.
    let mut conflicts;
    let mut c = Conn::new(persona, handler, env, conn);
    let lifetime = Duration::from_secs(limits.max_connection_secs);
    let idle = Duration::from_secs(limits.idle_timeout_secs);
    let start = Instant::now();
    // A limit too large for the clock means "about a century".
    let after = |t: Instant, d: Duration| {
        t.checked_add(d)
            .or_else(|| t.checked_add(Duration::from_secs(100 * 365 * 86_400)))
            .unwrap_or(t)
    };
    let life_end = after(start, lifetime);
    let mut idle_end = after(start, idle);
    let mut reader = FrameReader::new(framing);
    conflicts = c.join_scope();
    let wake = c.scope.as_ref().map(Membership::wake);
    // Set when the client stopped taking data.
    let mut stalled = false;
    // An error other than the client going away, reported once the connection is wound up.
    let mut failed = None;
    let end = loop {
        let now = Instant::now();
        if now >= idle_end && idle_end <= life_end {
            break EndReason::IdleTimeout;
        }
        if now >= life_end {
            break EndReason::LifetimeExceeded;
        }
        let mut until = idle_end.min(life_end);
        if let Some(t) = c.next_deadline() {
            until = until.min(t);
        }
        // `FrameReader::next` keeps partial frames across a timeout, so a timer firing in the
        // middle of a frame loses nothing.
        let mut outcome = tokio::select! {
            Some((conflict, done)) = next_conflict(&mut conflicts) => {
                c.apply_conflict(conflict, done)
            }
            // Another connection has given up what a waiting `CREATE` wants.
            () = woken(wake.as_deref()) => FrameOutcome::default(),
            read = tokio::time::timeout_at(until, reader.next(&mut io)) => match read {
                // What is due is done below, whatever ended the wait.
                Err(_) => FrameOutcome::default(),
                Ok(Err(e)) if is_disconnect(&e) => break EndReason::ClientClosed,
                Ok(Err(e)) => {
                    failed = Some(e);
                    break EndReason::ClientClosed;
                }
                Ok(Ok(frame)) => {
                    idle_end = after(Instant::now(), idle);
                    c.handle_frame(frame).await
                }
            },
        };
        // On every turn, not only when the timer ends the wait: the timer never does while the
        // client always has a frame ready.
        let now = Instant::now();
        if c.next_deadline().is_some_and(|t| t <= now) {
            outcome.frames.extend(c.expire(now).frames);
        }
        // Before the responses leave: a client acting on them must find the opens known.
        c.sync_scope();
        c.resume_parked(Instant::now()).await;
        c.resume_locks();
        c.deliver_changes();
        c.sync_scope();
        outcome
            .frames
            .extend(c.async_out.drain(..).map(|m| (0u8, m)));
        let others = std::mem::take(&mut c.delivering);
        // A client that takes nothing for as long as it may be idle is as good as gone.
        let by = after(Instant::now(), idle).min(life_end);
        let sent = tokio::time::timeout_at(by, async {
            Ok::<bool, io::Error>(
                (others.is_empty()
                    || await_delivery(&mut c, &mut conflicts, &mut io, others).await?)
                    && write_frames(&mut io, &outcome.frames).await?,
            )
        });
        match sent.await {
            Err(_) => {
                stalled = true;
                break if by == life_end {
                    EndReason::LifetimeExceeded
                } else {
                    EndReason::IdleTimeout
                };
            }
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => break EndReason::ClientClosed,
            Ok(Err(e)) => {
                failed = Some(e);
                break EndReason::ClientClosed;
            }
        }
        c.release_waiters();
        if let Some(reason) = outcome.close {
            break reason;
        }
        if c.summary.requests >= limits.max_requests {
            break EndReason::RequestLimit;
        }
    };
    // Flushing and shutting down wait for the client too; one that stopped reading gets no
    // second wait.
    let closing = if stalled {
        Instant::now()
    } else {
        after(Instant::now(), idle)
    };
    let _ = tokio::time::timeout_at(closing, io.flush()).await;
    // The `CREATE`s that still wait are over; nobody is left to answer.
    c.abandon_creates(|_| true, nt::CANCELLED);
    c.abandon_locks(nt::CANCELLED);
    // A connection that ends closes its opens: what was to be deleted on close is deleted,
    // and durable opens are kept for the client to take up again.
    c.close_delete_on_close().await;
    c.keep_durables();
    // The others are closed with it, and reported closed.
    let mut left: Vec<u64> = c.opens.keys().copied().collect();
    left.sort_unstable();
    for volatile in left {
        c.drop_open(volatile);
    }
    if c.persona.transport.drain_before_close && matches!(end, EndReason::ServerClosed { .. }) {
        drain_pending(&mut io).await;
    }
    let _ = tokio::time::timeout_at(closing, io.shutdown()).await;
    c.scope = None;
    if let Some(e) = failed {
        return Err(e.into());
    }
    c.summary.end = end;
    Ok(c.summary)
}

/// Reads and discards what the peer has already sent (bounded: 64 KiB, a few milliseconds).
async fn drain_pending(io: &mut (impl Io + ?Sized)) {
    let mut buf = [0u8; 4096];
    let mut total = 0usize;
    while total < 64 * 1024 {
        match tokio::time::timeout(Duration::from_millis(5), io.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => total += n,
            _ => break,
        }
    }
}

fn is_disconnect(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected
            // The kernel gave up on a peer that no longer answers.
            | io::ErrorKind::TimedOut
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::NetworkDown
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

/// How frames are read (from the persona's transport section and limits).
#[derive(Clone, Copy)]
struct FrameRules {
    max: u32,
    read_any_type: bool,
    drain_oversized: bool,
    check_protocol_first: bool,
}

/// Bytes read from the peer per `read` call.
const READ_CHUNK: usize = 16 * 1024;

/// Splits the byte stream into transport frames.
///
/// Cancel-safe: every await point is a single `read` into a buffer the reader owns, so a
/// timeout in the middle of a frame keeps what has arrived. Memory stays bounded by one frame
/// (at most `max` bytes, the limit) plus one read chunk: an oversized frame is never buffered.
struct FrameReader {
    rules: FrameRules,
    buf: Vec<u8>,
    /// An oversized frame being discarded: bytes still to skip, and the length to report.
    draining: Option<(u64, u32)>,
    chunk: Vec<u8>,
}

impl FrameReader {
    fn new(rules: FrameRules) -> Self {
        Self {
            rules,
            buf: Vec::new(),
            draining: None,
            chunk: vec![0u8; READ_CHUNK],
        }
    }

    /// The next frame, or an error (`UnexpectedEof` when the peer closes mid-frame or between
    /// frames).
    async fn next(&mut self, io: &mut (impl Io + ?Sized)) -> io::Result<Frame> {
        loop {
            if let Some(f) = self.parse() {
                return Ok(f);
            }
            let n = io.read(&mut self.chunk).await?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let got = self.chunk.get(..n).unwrap_or(&[]);
            match &mut self.draining {
                Some((left, _)) => {
                    let skip = usize::try_from(*left).unwrap_or(usize::MAX).min(got.len());
                    *left = left.saturating_sub(skip as u64);
                    self.buf.extend_from_slice(got.get(skip..).unwrap_or(&[]));
                }
                None => self.buf.extend_from_slice(got),
            }
        }
    }

    /// A complete frame from the buffer, if there is one.
    fn parse(&mut self) -> Option<Frame> {
        if let Some((left, len)) = self.draining {
            if left > 0 {
                return None;
            }
            self.draining = None;
            return Some(Frame::TooLarge(len));
        }
        let h = self.buf.get(..4)?;
        let kind = h[0];
        let len = u32::from_be_bytes([0, h[1], h[2], h[3]]);
        let known = matches!(kind, 0x00 | 0x81 | 0x85);
        if !known && !self.rules.read_any_type {
            self.buf.clear();
            return Some(Frame::BadType(kind));
        }
        let mut judged = len;
        if self.rules.check_protocol_first && kind == 0x00 && len >= 4 {
            let p = self.buf.get(4..8)?;
            let known_proto = [
                smb2::PROTO_SMB2,
                smb2::PROTO_SMB1,
                smb2::PROTO_TRANSFORM,
                smb2::PROTO_COMPRESSED,
            ];
            if !known_proto.iter().any(|k| k[..] == *p) {
                // Judged at once: handle_payload closes on the unknown identifier.
                let head = p.to_vec();
                self.buf.clear();
                return Some(Frame::Session(head));
            }
            judged = len - 4;
        }
        if judged > self.rules.max {
            if !self.rules.drain_oversized {
                self.buf.clear();
                return Some(Frame::TooLarge(judged));
            }
            // Discard without keeping anything; ends early only when the peer closes.
            let have = self.buf.len().saturating_sub(4);
            let take = have.min(len as usize);
            self.buf.drain(..4 + take);
            let left = u64::from(len).saturating_sub(take as u64);
            if left == 0 {
                return Some(Frame::TooLarge(judged));
            }
            self.draining = Some((left, judged));
            return None;
        }
        let total = 4usize.checked_add(len as usize)?;
        if self.buf.len() < total {
            return None;
        }
        let payload = self.buf.get(4..total)?.to_vec();
        self.buf.drain(..total);
        Some(match kind {
            0x00 => Frame::Session(payload),
            0x81 => Frame::SessionRequest(payload),
            0x85 => Frame::Keepalive,
            t => Frame::BadType(t),
        })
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

/// The most response bytes one frame carries: the transport's length field has 24 bits, less
/// room for a transform header and for the error responses of the commands refused beyond it
/// (at most `MAX_COMPOUND` of them, under 100 bytes each).
const MAX_RESPONSE_BYTES: usize = 0x00FF_FFFF - 0x1_0000;

/// Commands whose response a short request makes long.
fn answers_in_bulk(command: u16) -> bool {
    matches!(
        command,
        cmd::READ | cmd::IOCTL | cmd::QUERY_DIRECTORY | cmd::QUERY_INFO
    )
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
    /// Cipher sessions encrypt with: from `SMB2_ENCRYPTION_CAPABILITIES` (3.1.1), or AES-128-CCM
    /// when 3.0 or 3.0.2 was negotiated with `SMB2_GLOBAL_CAP_ENCRYPTION`.
    pub(crate) cipher: Option<u16>,
    /// What `SMB2_COMPRESSION_CAPABILITIES` agreed on; `None` when compressed messages are not
    /// accepted.
    pub(crate) compression: Option<Compression>,
}

/// Compression agreed for a 3.1.1 connection.
#[derive(Clone, Debug)]
pub(crate) struct Compression {
    /// Algorithms both sides named and this engine can decompress.
    pub(crate) algorithms: Vec<u16>,
    pub(crate) chained: bool,
}

pub(crate) struct Tree {
    pub(crate) share_index: usize,
    pub(crate) share_name: String,
    pub(crate) kind: ShareKind,
    pub(crate) maximal_access: u32,
    pub(crate) fs: Option<Arc<dyn SmbFilesystem>>,
    /// The share requires encryption (`SMB2_SHAREFLAG_ENCRYPT_DATA` granted on this tree).
    pub(crate) encrypt: bool,
}

pub(crate) struct Session {
    pub(crate) valid: bool,
    pub(crate) kind: SessionKind,
    pub(crate) principal: SessionPrincipal,
    pub(crate) signing_key: Option<SigningKey>,
    /// `signing_key` comes from the all-zero session key of an anonymous or guest session.
    pub(crate) zero_key: bool,
    /// The key the RPC services on pipes are given (passwords in `svcctl` calls).
    pub(crate) app_key: Option<[u8; 16]>,
    pub(crate) signing_required: bool,
    /// Encryption keys and nonce state, once authenticated with a session key.
    pub(crate) cipher: Option<SessionCipher>,
    /// Every response of the session is encrypted (`SMB2_SESSION_FLAG_ENCRYPT_DATA`).
    pub(crate) encrypt_data: bool,
    pub(crate) preauth: [u8; 64],
    pub(crate) exchange: Option<Box<dyn TokenExchange>>,
    pub(crate) mechanism: &'static str,
    pub(crate) legs: u32,
    pub(crate) trees: HashMap<u32, Tree>,
}

/// A session's encryption state.
#[derive(Clone, Debug)]
pub(crate) struct SessionCipher {
    pub(crate) keys: crypto::CipherKeys,
    /// Messages encrypted so far (the counter of [`EncryptionNonce::Counter`]).
    pub(crate) nonce_low: u64,
    /// Fixed per-session part of a counter nonce.
    pub(crate) nonce_high: u64,
}

impl SessionCipher {
    /// The next response nonce (16 bytes; only the cipher's nonce length is used).
    fn next_nonce(&mut self, scheme: EncryptionNonce, env: &dyn Env) -> [u8; 16] {
        let mut nonce = [0u8; 16];
        let n = self.keys.algo.nonce_len();
        match scheme {
            EncryptionNonce::Random => {
                if let Some(part) = nonce.get_mut(..n) {
                    env.fill_random(part);
                }
            }
            EncryptionNonce::Counter => {
                self.nonce_low = self.nonce_low.wrapping_add(1);
                nonce[..8].copy_from_slice(&self.nonce_low.to_le_bytes());
                let high = self.nonce_high.to_le_bytes();
                for (d, s) in nonce.iter_mut().take(n).skip(8).zip(high.iter()) {
                    *d = *s;
                }
            }
        }
        nonce
    }
}

pub(crate) struct Enumeration {
    pub(crate) entries: Vec<(String, FileMeta)>,
    pub(crate) cursor: usize,
    pub(crate) returned_any: bool,
}

// Almost every open is a file, and their number is bounded: not worth an indirection.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Target {
    File {
        /// The filesystem's open, closed when the engine's open goes.
        handle: FsOpen,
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
    /// `ShareAccess`.
    pub(crate) share: u32,
    pub(crate) target: Target,
    pub(crate) bytes_read: u64,
    pub(crate) bytes_written: u64,
    /// Written since the write time was last told to watchers.
    pub(crate) unreported_write: bool,
    /// The `CREATE` asked for deletion on close: closing this open marks the name, whatever
    /// marks were set or cleared before.
    pub(crate) delete_option: bool,
    /// The name is marked for deletion through this open (`FileDispositionInformation`),
    /// which other opens see at once. Clearing the mark through any open clears it here.
    pub(crate) disposed: bool,
    /// A `WRITE` has been made through this open.
    pub(crate) has_written: bool,
    /// The `AllocationSize` the `CREATE` asked for, reported while the file needs no more.
    pub(crate) reserved: u64,
    /// Oplock level held (0 when none or when the open holds a lease).
    pub(crate) oplock: u8,
    /// Level an oplock break notification asked for, until acknowledged.
    pub(crate) oplock_breaking_to: Option<u8>,
    /// The file changed while that break was open: what is left of the caching breaks once it
    /// is acknowledged.
    pub(crate) read_break_due: bool,
    /// Key of the lease this open belongs to.
    pub(crate) lease_key: Option<[u8; 16]>,
    /// The `ParentLeaseKey` the open's lease request named: what this open changes does not
    /// break that lease on its directory.
    pub(crate) parent_lease_key: Option<[u8; 16]>,
    /// The `CreateGuid` of the `DH2Q` the open was asked with.
    pub(crate) create_guid: Option<[u8; 16]>,
    /// The file position queries report.
    pub(crate) position: u64,
    /// The open was made durable.
    pub(crate) durable: Option<oplock::DurableInfo>,
}

impl Open {
    /// Identity of the file for share modes, oplocks, leases and byte-range locks (see
    /// [`file_key`]).
    pub(crate) fn file_key(&self) -> Option<String> {
        match &self.target {
            Target::File { path, meta, fs, .. } => Some(file_key(
                &self.share_name,
                path,
                Some(meta),
                fs.has_hard_links(),
            )),
            Target::Pipe { .. } => None,
        }
    }

    /// The name the open has its file under (see [`name_key`]): what a deletion is asked of.
    pub(crate) fn name_key(&self) -> Option<String> {
        match &self.target {
            Target::File { path, .. } => Some(name_key(&self.share_name, path)),
            Target::Pipe { .. } => None,
        }
    }
}

/// A name in a share, case-insensitive: what a mark for deletion is set on, and the identity
/// of a directory or of a file on a filesystem without hard links.
pub(crate) fn name_key(share: &str, path: &SmbPath) -> String {
    format!(
        "{}{}",
        share.to_uppercase(),
        path.to_string().to_uppercase()
    )
}

/// Identity of a file for conflicts between opens. Where the filesystem gives files further
/// names, a file is what its `file_id` says, whichever name opened it; a named stream is told
/// apart from the unnamed one. Directories, and files that do not exist yet, go by name.
pub(crate) fn file_key(
    share: &str,
    path: &SmbPath,
    meta: Option<&FileMeta>,
    hard_links: bool,
) -> String {
    match meta {
        Some(m) if hard_links && !m.is_directory && m.file_id != 0 => {
            let stream = path
                .name()
                .split_once(':')
                .map_or(String::new(), |(_, s)| format!(":{}", s.to_uppercase()));
            format!("{}\u{1}{}{stream}", share.to_uppercase(), m.file_id)
        }
        _ => name_key(share, path),
    }
}

/// A lease (MS-SMB2 3.3.1.4), shared by the opens that carry its key.
#[derive(Clone)]
pub(crate) struct Lease {
    /// [`Open::file_key`] of the file it caches.
    pub(crate) file: String,
    /// [`Open::name_key`] of the name it was asked with: a lease is tied to it.
    pub(crate) name: String,
    /// Granted state (bits read 0x1, handle 0x2, write 0x4).
    pub(crate) state: u32,
    /// State a break notification asked for, until acknowledged.
    pub(crate) breaking_to: Option<u32>,
    /// As [`Open::read_break_due`].
    pub(crate) read_break_due: bool,
    /// Version 2 lease epoch.
    pub(crate) epoch: u16,
    pub(crate) version2: bool,
    /// Session whose keys protect break notifications.
    pub(crate) session_id: u64,
    pub(crate) tree_id: u32,
}

pub(crate) struct PendingNotify {
    pub(crate) message_id: u64,
    pub(crate) async_id: u64,
    pub(crate) session_id: u64,
    pub(crate) tree_id: u32,
    pub(crate) volatile: u64,
    /// Largest answer the request takes.
    pub(crate) output_length: u32,
    /// The request came encrypted: so does its completion.
    pub(crate) encrypted: bool,
}

/// A pipe `READ` waiting for data (see `rpc.empty_read_wait_ms`).
pub(crate) struct PendingRead {
    pub(crate) message_id: u64,
    pub(crate) async_id: u64,
    pub(crate) credit_charge: u16,
    pub(crate) session_id: u64,
    pub(crate) tree_id: u32,
    pub(crate) volatile: u64,
    pub(crate) length: u32,
    pub(crate) signed: bool,
    pub(crate) encrypted: bool,
    pub(crate) deadline: Instant,
}

#[derive(Default)]
pub(crate) struct Counters {
    pub(crate) session: u64,
    pub(crate) tree: u64,
    pub(crate) persistent: u64,
    pub(crate) volatile: u64,
    pub(crate) assoc: u64,
    pub(crate) async_id: u64,
    pub(crate) open: u64,
}

/// The filesystem's side of an open: [`SmbFilesystem::close`] runs when it is dropped.
pub(crate) struct FsOpen {
    pub(crate) fs: Arc<dyn SmbFilesystem>,
    pub(crate) id: OpenId,
}

impl Drop for FsOpen {
    fn drop(&mut self) {
        self.fs.close(self.id);
    }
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
    /// Set the signed flag over these bytes instead of computing a signature.
    pub(crate) signature: Option<[u8; 16]>,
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
    /// Interim response: sent with `CreditCharge` 0.
    pub(crate) interim: bool,
    /// Never encrypt this response (refusal of an unencrypted request).
    pub(crate) no_encrypt: bool,
}

impl Reply {
    pub(crate) fn ok(body: Vec<u8>) -> Self {
        Self::with_status(nt::SUCCESS, body)
    }

    /// Nothing now: the request has been kept and is answered when it has run.
    pub(crate) fn later() -> Self {
        let mut r = Self::ok(Vec::new());
        r.suppress = true;
        r
    }

    pub(crate) fn with_status(status: u32, body: Vec<u8>) -> Self {
        Self {
            status,
            body,
            session_id: None,
            tree_id: None,
            file_id: None,
            sign: None,
            signature: None,
            no_sign: false,
            preauth_session: None,
            preauth_connection: false,
            close: None,
            suppress: false,
            async_id: None,
            credits: None,
            interim: false,
            no_encrypt: false,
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
    /// Session whose keys encrypt the frame (the first message of a compound decides).
    seal: Option<u64>,
}

pub(crate) struct Conn {
    pub(crate) persona: Arc<SmbPersona>,
    pub(crate) handler: Arc<dyn SmbHandler>,
    pub(crate) env: Arc<dyn Env>,
    pub(crate) conn: ConnInfo,
    /// `{pid}` and `{unique}` of this connection's temporary names, drawn when first needed.
    pub(crate) temporary_ids: Option<(u32, u64)>,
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
    /// What the watched directory handles have been told.
    pub(crate) watches: Watches,
    /// This connection's place among those that tell each other of changes.
    pub(crate) changes: ChangeMember,
    /// Place among the connections whose caching conflicts with this one's. Declared before
    /// `waiters`, so that it is left before they are answered.
    pub(crate) scope: Option<Membership>,
    /// Extended attributes and descriptors clients set, those of the scope when there is one.
    pub(crate) kept: Arc<crate::kept::KeptFiles>,
    /// Other connections waiting to hear that their conflict is dealt with, each with the
    /// file whose breaks it waits for (`None`: only for the breaks to be written).
    pub(crate) waiters: Vec<(Option<String>, Done)>,
    /// `CREATE`s waiting for a break to be acknowledged.
    pub(crate) parked: Vec<oplock::ParkedCreate>,
    /// Handles whose write time is told again, with when. At most one per open.
    pub(crate) write_times: Vec<(u64, Instant)>,
    /// Breaks awaiting an acknowledgement, with when they take effect without it.
    pub(crate) break_deadlines: Vec<(oplock::Broken, Instant)>,
    /// The request being handled may be answered later.
    pub(crate) may_wait: bool,
    /// The waiting `CREATE` being run again: its `AsyncId`, deadline and number of runs.
    pub(crate) resuming: Option<(u64, Instant, u8)>,
    /// The opens changed since the scope was last told.
    pub(crate) scope_dirty: bool,
    /// Other connections writing breaks that this connection's request caused.
    pub(crate) delivering: Vec<Delivery>,
    pub(crate) counters: Counters,
    pub(crate) outstanding: u32,
    /// Messages to send before the current frame's responses (asynchronous completions).
    pub(crate) async_out: Vec<Vec<u8>>,
    /// Messages to send after the current frame's responses, each in its own frame.
    pub(crate) late_out: Vec<Vec<u8>>,
    /// Granted `MessageId` window: lowest id not yet used, first id not granted.
    pub(crate) seq_low: u64,
    pub(crate) seq_high: u64,
    /// Ids used inside the window (bounded by the window size).
    pub(crate) seq_used: BTreeSet<u64>,
    /// Session whose keys encrypt the responses of the frame being handled (the request came
    /// in a transform message). Responses are then not signed.
    pub(crate) encrypt_for: Option<u64>,
    /// Names marked for deletion whose marking open closed while others stayed (only
    /// without a caching scope, which otherwise holds them).
    pub(crate) orphans: std::collections::HashSet<String>,
    /// Keys of a session logged off by the frame being handled, so that its `LOGOFF` response
    /// can still be encrypted.
    pub(crate) retired_cipher: Option<(u64, SessionCipher)>,
    /// Leases by key.
    pub(crate) leases: HashMap<[u8; 16], Lease>,
    /// Pipe reads waiting for data, oldest first.
    pub(crate) pending_reads: Vec<PendingRead>,
    /// `LOCK`s waiting for a range, oldest first.
    pub(crate) pending_locks: Vec<lock::PendingLock>,
    /// This connection's place in the byte-range lock table of its scope (its own without one).
    pub(crate) locks: LockMember,
    /// The handler's overlay of services and keys, shared as it likes.
    pub(crate) shared_host: Option<Arc<dyn SmbHost>>,
    /// Without one, this connection's own, made when first needed.
    own_host: Option<Arc<MemHost>>,
    /// Files written on this connection, for linking them to command lines.
    pub(crate) uploads: VecDeque<Upload>,
}

/// Writes `frames`; `false` when the peer is gone.
async fn write_frames(
    io: &mut (impl Io + ?Sized),
    frames: &[(u8, Vec<u8>)],
) -> Result<bool, io::Error> {
    for (kind, payload) in frames {
        if let Err(e) = write_frame(io, *kind, payload).await {
            if is_disconnect(&e) {
                return Ok(false);
            }
            return Err(e);
        }
    }
    Ok(true)
}

/// Holds a reply until the other connections of the scope have written the breaks its request
/// caused, at most `limits.break_delivery_ms`. Conflicts arriving meanwhile are served, so
/// that two connections breaking each other do not wait for one another. `false` when the
/// peer is gone.
async fn await_delivery(
    c: &mut Conn,
    conflicts: &mut Option<mpsc::Receiver<Notice>>,
    io: &mut (impl Io + ?Sized),
    others: Vec<Delivery>,
) -> Result<bool, io::Error> {
    let limit = Duration::from_millis(c.persona.limits.break_delivery_ms.into());
    let mut others = others;
    let timeout = tokio::time::sleep(limit);
    tokio::pin!(timeout);
    let mut waited = 0;
    while let Some(other) = others.get_mut(waited) {
        tokio::select! {
            () = &mut timeout => {
                // Not waited for again until they take a conflict up.
                if let Some(scope) = &c.scope {
                    scope.give_up_on(others.get_mut(waited..).unwrap_or_default());
                }
                break;
            }
            () = other.done() => waited += 1,
            Some((conflict, done)) = next_conflict(conflicts) => {
                let outcome = c.apply_conflict(conflict, done);
                if !write_frames(io, &outcome.frames).await? {
                    return Ok(false);
                }
                c.release_waiters();
            }
        }
    }
    Ok(true)
}

/// Completes when a connection this one waits for has something new; never without a scope.
async fn woken(wake: Option<&Notify>) {
    match wake {
        Some(n) => n.notified().await,
        None => std::future::pending().await,
    }
}

/// The next conflict of the scope; never ready for a connection without one.
async fn next_conflict(rx: &mut Option<mpsc::Receiver<Notice>>) -> Option<Notice> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// Whether closing an open lets waiting byte-range locks try again.
fn closing_wakes(persona: &SmbPersona) -> bool {
    persona
        .files
        .byte_range_locks
        .is_some_and(|l| l.close_wakes_waiters)
}

impl Conn {
    /// A number for a new open: never reused, and nobody's in the caching scope.
    pub(crate) fn next_open_id(&mut self) -> OpenId {
        self.counters.open = match &self.scope {
            Some(scope) => scope.next_open(),
            None => self.counters.open.wrapping_add(1),
        };
        OpenId(self.counters.open)
    }

    /// Joins the caching scope the handler names for this connection, if any.
    fn join_scope(&mut self) -> Option<mpsc::Receiver<Notice>> {
        let scope = self.handler.caching_scope(&self.conn)?;
        let locks = scope.locks();
        let changes = scope.changes();
        self.kept = scope.kept();
        let (membership, rx) = scope.join();
        self.locks = locks.join(Some(membership.wake()), closing_wakes(&self.persona));
        let backlog = self.persona.limits.max_notify_backlog_bytes as usize;
        self.changes = changes.join(Some(membership.wake()), backlog);
        self.scope = Some(membership);
        Some(rx)
    }

    fn new(
        persona: Arc<SmbPersona>,
        handler: Arc<dyn SmbHandler>,
        env: Arc<dyn Env>,
        conn: ConnInfo,
    ) -> Self {
        let shared_host = handler.host(&conn);
        let locks = Arc::new(LockTable::default()).join(None, closing_wakes(&persona));
        let backlog = persona.limits.max_notify_backlog_bytes as usize;
        Self {
            persona,
            handler,
            env,
            conn,
            temporary_ids: None,
            summary: SmbSummary::default(),
            first_frame: true,
            smb1_upgraded: false,
            smb1_legacy: None,
            neg: None,
            preauth: [0u8; 64],
            sessions: HashMap::new(),
            opens: HashMap::new(),
            notifies: Vec::new(),
            watches: Watches::default(),
            changes: Arc::new(ChangeHub::default()).join(None, backlog),
            scope: None,
            kept: Arc::default(),
            waiters: Vec::new(),
            parked: Vec::new(),
            orphans: std::collections::HashSet::new(),
            break_deadlines: Vec::new(),
            write_times: Vec::new(),
            may_wait: false,
            resuming: None,
            scope_dirty: false,
            delivering: Vec::new(),
            counters: Counters::default(),
            outstanding: 1,
            async_out: Vec::new(),
            late_out: Vec::new(),
            seq_low: 0,
            seq_high: 1,
            seq_used: BTreeSet::new(),
            encrypt_for: None,
            retired_cipher: None,
            leases: HashMap::new(),
            pending_reads: Vec::new(),
            pending_locks: Vec::new(),
            locks,
            shared_host,
            own_host: None,
            uploads: VecDeque::new(),
        }
    }

    /// The machine the `svcctl` and `winreg` pipes of this connection answer for.
    pub(crate) fn host(&mut self) -> Arc<dyn SmbHost> {
        if let Some(h) = &self.shared_host {
            return h.clone();
        }
        let rp = &self.persona.rpc;
        self.own_host
            .get_or_insert_with(|| {
                Arc::new(MemHost::new(
                    rp.services.as_ref(),
                    rp.registry.as_ref(),
                    rp.host_limits,
                ))
            })
            .clone()
    }

    /// The files clients wrote, this connection's and those the shared overlay knows.
    pub(crate) fn all_uploads(&self) -> Vec<Upload> {
        let mut all: Vec<Upload> = self.uploads.iter().cloned().collect();
        if let Some(h) = &self.shared_host {
            for u in h.uploads() {
                if !all.iter().any(|a| {
                    a.share.eq_ignore_ascii_case(&u.share) && a.path.eq_ignore_ascii_case(&u.path)
                }) {
                    all.push(u);
                }
            }
        }
        all
    }

    /// Whether the response to `req` (or a message about it) is encrypted, and with which
    /// session's keys: always when the request came encrypted, otherwise when the session or
    /// the tree requires encryption (MS-SMB2 3.3.4.1.4). `SESSION_SETUP` responses are only
    /// encrypted when their request was.
    fn seal_for(&self, session_id: u64, tree_id: u32, command: u16) -> Option<u64> {
        if let Some(sid) = self.encrypt_for {
            return Some(sid);
        }
        if command == cmd::SESSION_SETUP || command == cmd::NEGOTIATE {
            return None;
        }
        let s = self.sessions.get(&session_id)?;
        if !s.valid || s.cipher.is_none() {
            return None;
        }
        // The client learns that a tree requires encryption from the TREE_CONNECT response.
        let tree = command != cmd::TREE_CONNECT && s.trees.get(&tree_id).is_some_and(|t| t.encrypt);
        (s.encrypt_data || tree).then_some(session_id)
    }

    /// Wraps one message (or compound) in a transform header with the keys of session `sid`.
    fn seal_message(&mut self, sid: u64, plain: &[u8]) -> Option<Vec<u8>> {
        let scheme = self.persona.session.encryption_nonce;
        let env = self.env.clone();
        let cipher = match self.sessions.get_mut(&sid).and_then(|s| s.cipher.as_mut()) {
            Some(c) => c,
            None => match &mut self.retired_cipher {
                Some((id, c)) if *id == sid => c,
                _ => return None,
            },
        };
        let nonce = cipher.next_nonce(scheme, env.as_ref());
        crypto::encrypt(&cipher.keys, &nonce, sid, plain)
    }

    /// Finishes a message sent outside the request/response flow of the current frame (an
    /// asynchronous completion or a break notification): encrypts it when `seal` names a
    /// session with keys, otherwise signs it with `sign`.
    pub(crate) fn finish_out_of_band(
        &mut self,
        mut msg: Vec<u8>,
        seal: Option<u64>,
        sign: Option<SigningKey>,
    ) -> Vec<u8> {
        if let Some(sid) = seal
            && let Some(sealed) = self.seal_message(sid, &msg)
        {
            return sealed;
        }
        if let Some(k) = sign {
            crypto::sign(&k, &mut msg);
        }
        msg
    }

    /// Session whose keys encrypt a message about an open of `session_id` / `tree_id`.
    pub(crate) fn seal_for_open(
        &self,
        session_id: u64,
        tree_id: u32,
        encrypted: bool,
    ) -> Option<u64> {
        if encrypted {
            return Some(session_id);
        }
        let s = self.sessions.get(&session_id)?;
        if !s.valid || s.cipher.is_none() {
            return None;
        }
        let tree = s.trees.get(&tree_id).is_some_and(|t| t.encrypt);
        (s.encrypt_data || tree).then_some(session_id)
    }

    pub(crate) fn emit(&mut self, event: SmbEvent) {
        if matches!(event, SmbEvent::Anomaly { .. }) {
            self.summary.anomalies = self.summary.anomalies.saturating_add(1);
        }
        if let SmbEvent::FileWrite {
            share,
            path,
            offset,
            length,
            accepted: true,
            ..
        } = &event
        {
            let upload = Upload {
                share: share.clone(),
                path: path.clone(),
                size: offset.saturating_add(u64::from(*length)),
            };
            if let Some(h) = &self.shared_host {
                h.record_upload(upload.clone());
            }
            host::record(
                &mut self.uploads,
                upload,
                self.persona.rpc.host_limits.max_uploads,
            );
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

    /// Whether a `CREATE`, `READ` or `WRITE` response with nothing in its variable part
    /// still carries one byte of it.
    pub(crate) fn pads_empty(&self) -> bool {
        !self.persona.files.trim_empty_buffers
    }

    /// Body of an interim `STATUS_PENDING` response.
    pub(crate) fn pending_body(&self) -> Vec<u8> {
        vec![9, 0, 0, 0, 0, 0, 0, 0, self.persona.rpc.interim_pad]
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
        if self.encrypt_for.is_some() {
            return None;
        }
        let s = self.sessions.get(&session_id)?;
        if !s.valid || (s.kind != SessionKind::Authenticated && !s.zero_key) {
            return None;
        }
        let key = s.signing_key.as_ref()?;
        (s.signing_required || request_signed).then(|| key.clone())
    }

    fn grant(&mut self, hdr: &Header, status: u32) -> u16 {
        let c = self.persona.credits;
        let charge = u32::from(hdr.credit_charge.max(1));
        self.outstanding = self.outstanding.saturating_sub(charge);
        let room = c.max_outstanding.saturating_sub(self.outstanding);
        let mut g = match c.scheme {
            CreditScheme::Clamped => {
                let want = u32::from(
                    hdr.credits
                        .max(c.min_grant)
                        .min(c.max_grant.max(c.min_grant)),
                );
                let mut g = want.min(room);
                if g == 0 && self.outstanding == 0 {
                    g = 1;
                }
                g
            }
            CreditScheme::ChargePlusRequested {
                session_setup_extra_only_on_success,
            } => {
                let extra = u32::from(hdr.credits.max(1)) - 1;
                let extra = if hdr.command == cmd::NEGOTIATE
                    || (hdr.command == cmd::SESSION_SETUP
                        && session_setup_extra_only_on_success
                        && status != nt::SUCCESS)
                {
                    0
                } else {
                    extra
                };
                charge.saturating_add(extra).min(room)
            }
        };
        g = g.min(u32::from(u16::MAX));
        self.outstanding = self.outstanding.saturating_add(g);
        self.seq_high = self.seq_high.saturating_add(u64::from(g));
        u16::try_from(g).unwrap_or(u16::MAX)
    }

    /// Whether a multi-credit request carries a `CreditCharge` below
    /// `(max(SendPayloadSize, ExpectedResponseSize) - 1) / 65536 + 1` (MS-SMB2 3.3.5.2.5). Only
    /// on dialects past 2.0.2 with `SMB2_GLOBAL_CAP_LARGE_MTU`.
    fn undercharged(&self, hdr: &Header, msg: &[u8]) -> bool {
        let Some(neg) = &self.neg else {
            return false;
        };
        if neg.dialect <= 0x0202 || neg.entry.capabilities & 0x0000_0004 == 0 {
            return false;
        }
        let b = |off: usize| crate::wire::le_u32(msg, HEADER_LEN + off).map_or(0, u64::from);
        let payload = match hdr.command {
            cmd::READ | cmd::WRITE | cmd::CHANGE_NOTIFY | cmd::SET_INFO => b(4),
            cmd::QUERY_INFO => b(4).max(b(12)),
            cmd::QUERY_DIRECTORY => b(28),
            cmd::IOCTL => (b(28) + b(40)).max(b(32) + b(44)),
            _ => return false,
        };
        let need = if payload == 0 {
            1
        } else {
            (payload - 1) / 65536 + 1
        };
        u64::from(hdr.credit_charge.max(1)) < need
    }

    /// Records the use of `MessageId`s `[mid, mid + charge)`; false when one of them was not
    /// granted or was already used.
    fn consume_sequence(&mut self, hdr: &Header) -> bool {
        let charge = u64::from(hdr.credit_charge.max(1));
        let Some(end) = hdr.message_id.checked_add(charge) else {
            return false;
        };
        if hdr.message_id < self.seq_low || end > self.seq_high {
            return false;
        }
        if self.seq_used.range(hdr.message_id..end).next().is_some() {
            return false;
        }
        for m in hdr.message_id..end {
            self.seq_used.insert(m);
        }
        while self.seq_used.remove(&self.seq_low) {
            self.seq_low = self.seq_low.saturating_add(1);
        }
        true
    }

    pub(crate) async fn handle_frame(&mut self, frame: Frame) -> FrameOutcome {
        let first = std::mem::replace(&mut self.first_frame, false);
        // What other connections did before this frame was sent is known before it is handled.
        self.deliver_changes();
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
            Frame::Keepalive
                if first && self.persona.transport.keepalive_first == KeepaliveFirst::Close =>
            {
                self.anomaly(
                    AnomalyKind::BadTransportType,
                    None,
                    "keep-alive as first frame",
                    &[0x85],
                );
                FrameOutcome::close("keep-alive as first frame")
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
            smb2::PROTO_TRANSFORM => self.handle_transform(p).await,
            smb2::PROTO_COMPRESSED => match self.decompress(p) {
                Some(plain) => self.handle_smb2(&plain).await,
                None => FrameOutcome::close("compressed message refused"),
            },
            _ => {
                self.anomaly(AnomalyKind::UnknownProtocol, None, "unknown protocol id", p);
                FrameOutcome::close("unknown protocol")
            }
        }
    }

    /// An encrypted message: decrypt with the session's keys, handle the SMB2 message(s)
    /// inside, and encrypt every response produced. A message that cannot be decrypted closes
    /// the connection (MS-SMB2 3.3.5.2.1.1).
    async fn handle_transform(&mut self, p: &[u8]) -> FrameOutcome {
        let sid = crypto::transform_session_id(p);
        let state = sid.and_then(|sid| {
            self.sessions
                .get(&sid)
                .filter(|s| s.valid)
                .and_then(|s| s.cipher.clone())
        });
        let (Some(sid), Some(state)) = (sid, state) else {
            self.anomaly(
                AnomalyKind::EncryptedMessage,
                None,
                "transform message for a session without encryption keys",
                p,
            );
            return FrameOutcome::close("encrypted message without keys");
        };
        let Some(mut plain) = crypto::decrypt(&state.keys, p) else {
            self.anomaly(
                AnomalyKind::EncryptedMessage,
                None,
                "transform message failed to decrypt",
                p,
            );
            return FrameOutcome::close("decryption failed");
        };
        // A sender that both compresses and encrypts does the compression first.
        if plain.get(..4) == Some(&smb2::PROTO_COMPRESSED[..]) {
            match self.decompress(&plain) {
                Some(m) => plain = m,
                None => return FrameOutcome::close("compressed message refused"),
            }
        }
        if plain.get(..4) != Some(&smb2::PROTO_SMB2[..]) {
            self.anomaly(
                AnomalyKind::EncryptedMessage,
                None,
                "transform message does not hold an SMB2 message",
                &plain,
            );
            return FrameOutcome::close("bad encrypted payload");
        }
        // MS-SMB2 3.3.5.2.1.1: the decrypted message belongs to the transform's session.
        if Header::parse(&plain).is_some_and(|h| h.session_id != sid) {
            self.anomaly(
                AnomalyKind::EncryptedMessage,
                None,
                "decrypted message names another session",
                &plain,
            );
            return FrameOutcome::close("encrypted message for another session");
        }
        // Responses of the frame are encrypted by `assemble` with the same session's keys.
        self.encrypt_for = Some(sid);
        let out = self.handle_smb2(&plain).await;
        self.encrypt_for = None;
        out
    }

    /// The SMB2 message inside a compressed one (MS-SMB2 3.3.5.2.1.2), or `None` after
    /// recording why it is refused.
    fn decompress(&mut self, p: &[u8]) -> Option<Vec<u8>> {
        let result = match self.neg.as_ref().and_then(|n| {
            let c = n.compression.as_ref()?;
            Some((&n.entry, c))
        }) {
            None => Err("compression not negotiated".to_string()),
            Some((e, c)) => {
                // MS-SMB2 3.3.5.2.1.2, and never more than a frame may hold.
                let largest = e
                    .max_transact_size
                    .max(e.max_read_size)
                    .max(e.max_write_size);
                let max = largest
                    .saturating_add(256 + 16)
                    .min(self.persona.limits.max_frame_bytes);
                let max = usize::try_from(max).unwrap_or(usize::MAX);
                match compress::decompress(p, &c.algorithms, c.chained, max) {
                    Ok(m) if m.get(..4) == Some(&smb2::PROTO_SMB2[..]) => Ok(m),
                    Ok(_) => Err("compressed data is not an SMB2 message".to_string()),
                    Err(e) => Err(e.to_string()),
                }
            }
        };
        match result {
            Ok(m) => Some(m),
            Err(why) => {
                self.anomaly(AnomalyKind::CompressedMessage, None, why, p);
                None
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
        // What the related requests that follow are answered when the chain has lost its
        // context (MS-SMB2 3.3.5.2.7.2).
        let mut chain_broken: Option<u32> = None;
        // Response bytes so far, and whether a response has already not fitted.
        let mut total = 0usize;
        let mut full = false;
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
            let hdr_related = hdr.flags & flags::RELATED != 0;
            let related = index > 0 && hdr_related;
            if self.persona.credits.enforce_sequence_window
                && hdr.command != cmd::CANCEL
                && !self.consume_sequence(&hdr)
            {
                self.anomaly(
                    AnomalyKind::MalformedHeader,
                    Some(hdr.command),
                    format!("MessageId {} outside the granted window", hdr.message_id),
                    &[],
                );
                close = Some(EndReason::ServerClosed {
                    detail: "message id outside the credit window".into(),
                });
                break;
            }
            if related
                && hdr.command == cmd::SESSION_SETUP
                && self.persona.session.close_on_related_session_setup
            {
                self.anomaly(
                    AnomalyKind::MalformedRequest,
                    Some(hdr.command),
                    "SESSION_SETUP inside a related compound",
                    &[],
                );
                built.clear();
                close = Some(EndReason::ServerClosed {
                    detail: "related session setup".into(),
                });
                break;
            }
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
            let undercharged =
                self.persona.credits.enforce_sequence_window && self.undercharged(&req.hdr, msg);
            if !related {
                chain_broken = None;
                // A chain cannot start with a related request.
                if index == 0 && hdr_related {
                    chain_broken = Some(self.persona.status.invalid_parameter);
                }
            }
            let broken = chain_broken.filter(|_| related || hdr_related);
            let reply = if let Some(status) = broken {
                let mut r = Reply::err(status);
                r.sign = self.response_key(req.session_id, req.signed());
                r
            } else if undercharged {
                // MS-SMB2 3.3.5.2.5: CreditCharge below what the payload needs.
                self.anomaly(
                    AnomalyKind::MalformedHeader,
                    Some(req.hdr.command),
                    format!("CreditCharge {} too small", req.hdr.credit_charge),
                    &[],
                );
                let mut r = Reply::err(self.persona.status.invalid_parameter);
                r.sign = self.response_key(req.session_id, req.signed());
                r
            } else if full && answers_in_bulk(req.hdr.command) {
                // Not run: the data would only be made to be thrown away.
                let mut r = Reply::err(self.persona.status.insufficient_resources);
                r.sign = self.response_key(req.session_id, req.signed());
                r
            } else {
                // Only the last request of a frame can be answered later.
                self.may_wait = req.hdr.next_command == 0;
                let reply = self.dispatch(&req).await;
                self.may_wait = false;
                reply
            };
            let reply = self.fit(&req, reply, &mut total, &mut full);
            chain_session = reply.session_id.unwrap_or(req.session_id);
            chain_tree = reply.tree_id.unwrap_or(req.tree_id);
            // Whether a command that needs no tree leaves one to relate to.
            if self.persona.compound.only_tree_commands_carry_the_tree
                && matches!(
                    req.hdr.command,
                    cmd::NEGOTIATE | cmd::SESSION_SETUP | cmd::LOGOFF | cmd::ECHO | cmd::CANCEL
                )
            {
                chain_tree = 0;
            }
            if reply.file_id.is_some() {
                chain_file = reply.file_id;
            } else if !related {
                chain_file = None;
            }
            chain_broken = self.broken_chain(req.hdr.command, reply.status, chain_broken);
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
        out.frames.extend(self.late_out.drain(..).map(|m| (0u8, m)));
        self.retired_cipher = None;
        out
    }

    /// The status related requests get after `command` answered `status`, given what they
    /// would have got before it. A failure to establish the session, tree or file that the
    /// chain continues with is passed on; a request refused for want of a session or tree
    /// leaves nothing to relate to; any other failure leaves the chain usable.
    fn broken_chain(&self, command: u16, status: u32, before: Option<u32>) -> Option<u32> {
        let st = self.persona.status;
        if before.is_some() {
            return before;
        }
        if !is_error(status) {
            return None;
        }
        match command {
            cmd::CREATE | cmd::SESSION_SETUP | cmd::TREE_CONNECT => Some(status),
            _ if status == st.user_session_deleted || status == st.network_name_deleted => {
                Some(st.invalid_parameter)
            }
            _ => None,
        }
    }

    /// The earliest time a pending operation must be completed.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        let reads = self.pending_reads.iter().map(|r| r.deadline);
        let creates = self.parked.iter().map(|p| p.deadline);
        let breaks = self.break_deadlines.iter().map(|(_, at)| *at);
        let writes = self.write_times.iter().map(|(_, at)| *at);
        reads.chain(creates).chain(breaks).chain(writes).min()
    }

    /// Completes the pending operations whose time is up.
    pub(crate) fn expire(&mut self, now: Instant) -> FrameOutcome {
        self.expire_breaks(now);
        self.expire_write_times(now);
        let (due, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.pending_reads)
            .into_iter()
            .partition(|r| r.deadline <= now);
        self.pending_reads = keep;
        let status = self.persona.status.pipe_empty;
        for r in due {
            self.complete_read(&r, status, &[]);
        }
        FrameOutcome {
            frames: self.async_out.drain(..).map(|m| (0u8, m)).collect(),
            close: None,
        }
    }

    /// Refuses a response that no longer fits the frame with the `total` bytes before it. An
    /// interim response stands for work that goes on, so it is never refused.
    fn fit(
        &mut self,
        req: &Request<'_>,
        reply: Reply,
        total: &mut usize,
        full: &mut bool,
    ) -> Reply {
        let size = HEADER_LEN
            .saturating_add(reply.body.len())
            .saturating_add(8);
        let sum = total.saturating_add(size);
        if sum <= MAX_RESPONSE_BYTES || is_error(reply.status) || reply.async_id.is_some() {
            *total = sum;
            return reply;
        }
        *full = true;
        self.anomaly(
            AnomalyKind::LimitReached,
            Some(req.hdr.command),
            "response longer than a frame",
            &[],
        );
        let mut refused = Reply::err(self.persona.status.insufficient_resources);
        refused.sign = reply.sign;
        refused.no_sign = reply.no_sign;
        refused.no_encrypt = reply.no_encrypt;
        refused.close = reply.close;
        refused
    }

    fn build(&mut self, req: &Request<'_>, related: bool, reply: Reply) -> Built {
        let credits = match reply.credits {
            Some(c) => {
                self.seq_high = self.seq_high.saturating_add(u64::from(c));
                c
            }
            None => self.grant(&req.hdr, reply.status),
        };
        let mut f = flags::SERVER_TO_REDIR | (req.hdr.flags & self.persona.echo_request_flags);
        // A first request that claims to be related is answered as it came, where the persona
        // says so.
        let claimed =
            self.persona.compound.related_flag_echoed && req.hdr.flags & flags::RELATED != 0;
        if related || claimed {
            f |= flags::RELATED;
        }
        if reply.async_id.is_some() {
            f |= flags::ASYNC;
        }
        if reply.signature.is_some() {
            f |= flags::SIGNED;
        }
        let h = Header {
            credit_charge: if reply.interim {
                0
            } else {
                req.hdr.credit_charge
            },
            status: reply.status,
            command: req.hdr.command,
            credits,
            flags: f,
            next_command: 0,
            message_id: req.hdr.message_id,
            async_id: reply.async_id.unwrap_or(0),
            process_id: req.hdr.process_id,
            tree_id: reply.tree_id.unwrap_or_else(|| {
                // A related request that found no tree to relate to keeps its own.
                let lost = related
                    && req.tree_id == 0
                    && self.persona.compound.only_tree_commands_carry_the_tree;
                if lost { req.hdr.tree_id } else { req.tree_id }
            }),
            session_id: reply.session_id.unwrap_or(req.session_id),
            signature: reply.signature.unwrap_or_default(),
        };
        let mut bytes = Vec::with_capacity(HEADER_LEN + reply.body.len());
        h.encode(&mut bytes);
        bytes.extend_from_slice(&reply.body);
        let seal = if reply.no_encrypt {
            None
        } else {
            self.seal_for(h.session_id, h.tree_id, h.command)
        };
        Built {
            bytes,
            sign: if reply.no_sign { None } else { reply.sign },
            preauth_session: reply.preauth_session,
            preauth_connection: reply.preauth_connection,
            seal,
        }
    }

    fn assemble(&mut self, mut built: Vec<Built>) -> Option<Vec<u8>> {
        if built.is_empty() {
            return None;
        }
        let seal = built.first().and_then(|b| b.seal);
        let n = built.len();
        let pads_last = n > 1 && self.persona.compound.pads_last_response;
        for (i, b) in built.iter_mut().enumerate() {
            if i + 1 < n || pads_last {
                while b.bytes.len() % 8 != 0 {
                    b.bytes.push(0);
                }
            }
            if i + 1 < n {
                let next = u32::try_from(b.bytes.len()).unwrap_or(0);
                crate::wire::patch(&mut b.bytes, 20, &next.to_le_bytes());
            }
            // Encrypted messages carry no signature (MS-SMB2 3.3.4.1.1).
            if seal.is_none()
                && let Some(k) = &b.sign
            {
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
        if let Some(sid) = seal
            && let Some(sealed) = self.seal_message(sid, &frame)
        {
            return Some(sealed);
        }
        Some(frame)
    }

    /// The refusal of a request whose signature is wrong, or missing where the session
    /// requires one (MS-SMB2 3.3.5.2.4 and 3.3.5.2.7). Encrypted requests carry none.
    fn signature_refusal(&mut self, req: &Request<'_>) -> Option<Reply> {
        if self.encrypt_for.is_some() {
            return None;
        }
        let session = self.sessions.get(&req.session_id).filter(|s| s.valid)?;
        let key = session.signing_key.clone()?;
        let signing_required = session.signing_required;
        let command = req.hdr.command;
        if req.signed() {
            if crypto::verify(&key, req.msg) {
                return None;
            }
            self.anomaly(
                AnomalyKind::BadSignature,
                Some(command),
                "signature mismatch",
                req.msg,
            );
        } else if signing_required {
            self.anomaly(
                AnomalyKind::UnsignedRequest,
                Some(command),
                "unsigned request on a signing session",
                &[],
            );
        } else {
            return None;
        }
        let mut r = Reply::err(self.persona.status.access_denied);
        if self.persona.session.sign_signature_errors {
            r.sign = self.response_key(req.session_id, true);
        }
        Some(r)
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
        let st = self.persona.status;
        if command > cmd::OPLOCK_BREAK
            && let Some(status) = st.unknown_command
        {
            self.anomaly(
                AnomalyKind::UnknownCommand,
                Some(command),
                format!("command {command:#06x}"),
                req.msg,
            );
            return Reply::err(status);
        }
        if command == cmd::IOCTL
            && self.persona.ioctl.validate_negotiate_without_session
            && !self.sessions.contains_key(&req.session_id)
            && let Some(r) = self.sessionless_validate_negotiate(req)
        {
            return r;
        }
        match command {
            cmd::SESSION_SETUP => return self.session_setup(req).await,
            cmd::CANCEL => return self.cancel(req),
            cmd::ECHO => {
                if req.msg.get(64..66) != Some(&4u16.to_le_bytes()[..]) {
                    return Reply::err(self.persona.status.invalid_parameter);
                }
                if self.persona.session.echo_checks_signing
                    && let Some(refusal) = self.signature_refusal(req)
                {
                    return refusal;
                }
                let mut r = Reply::ok(smb2::empty4_body());
                r.sign = self.response_key(req.session_id, req.signed());
                return r;
            }
            _ => {}
        }
        let Some(session) = self.sessions.get(&req.session_id) else {
            self.anomaly(
                AnomalyKind::UnknownHandle,
                Some(command),
                format!("unknown session {:#x}", req.session_id),
                &[],
            );
            let mut r = Reply::err(st.user_session_deleted);
            if self.persona.session.unknown_session_echoes_signature && req.signed() {
                r.signature = req.msg.get(48..64).and_then(|s| s.try_into().ok());
            }
            return r;
        };
        if !session.valid {
            if command == cmd::LOGOFF
                && let Some(status) = self.persona.session.in_progress_logoff_status
            {
                return Reply::err(status);
            }
            return Reply::err(st.access_denied);
        }
        if self.encrypt_for.is_none()
            && self.persona.session.reject_unencrypted
            && session.cipher.is_some()
        {
            // MS-SMB2 3.3.5.2.9 and 3.3.5.2.11: RejectUnencryptedAccess.
            let tree_requires = command != cmd::TREE_CONNECT
                && session.trees.get(&req.tree_id).is_some_and(|t| t.encrypt);
            if session.encrypt_data || tree_requires {
                self.anomaly(
                    AnomalyKind::Other,
                    Some(command),
                    "unencrypted request where encryption is required",
                    &[],
                );
                let mut r = Reply::err(st.access_denied);
                r.no_encrypt = true;
                r.sign = self.response_key(req.session_id, req.signed());
                return r;
            }
        }
        if let Some(refusal) = self.signature_refusal(req) {
            return refusal;
        }
        let Some(session) = self.sessions.get(&req.session_id) else {
            return Reply::err(st.user_session_deleted);
        };
        if self.encrypt_for.is_none() && !req.signed() {
            let sp = &self.persona.session;
            if command == cmd::TREE_CONNECT
                && session.kind == SessionKind::Authenticated
                && session.signing_key.is_some()
                && sp
                    .tree_connect_signed_min_dialect
                    .is_some_and(|min| self.neg.as_ref().is_some_and(|n| n.dialect >= min))
            {
                self.anomaly(
                    AnomalyKind::UnsignedRequest,
                    Some(command),
                    "unsigned TREE_CONNECT",
                    &[],
                );
                return Reply::err(st.access_denied);
            }
        } else if self.encrypt_for.is_none()
            && session.signing_key.is_none()
            && let Some(status) = self.persona.session.signed_request_without_key_status
        {
            self.anomaly(
                AnomalyKind::BadSignature,
                Some(command),
                "signed request on a session without a signing key",
                &[],
            );
            return Reply::err(status);
        }
        let sign = self.response_key(req.session_id, req.signed());
        let mut reply = match command {
            cmd::LOGOFF => self.logoff(req).await,
            cmd::TREE_CONNECT => self.tree_connect(req),
            cmd::OPLOCK_BREAK => self.break_ack(req),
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
                        cmd::IOCTL => self.ioctl(req).await,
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
                Reply::err(st.unknown_command.unwrap_or(st.not_supported))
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
