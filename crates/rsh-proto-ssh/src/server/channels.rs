//! Connection protocol (RFC 4254): channels, requests, flow control. Forwarding is captured
//! and refused or faked per persona; nothing is ever connected or bound.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use bytes::BytesMut;
use futures::future::{AbortHandle, Abortable};
use rsh_base::{BoxFuture, BoxedIo};
use tokio::io::AsyncWriteExt;
use tokio::sync::{Notify, mpsc};
use tokio::time::Duration;

use super::{Flow, Session, msg, pause};
use crate::backend::{
    ChannelReader, ChannelTag, ChannelWriter, Closing, Consumed, ExitStatus, FarEnd, Output,
    PtyRequest, SessionIo, SessionKind, SessionRequest, SessionSignal,
};
use crate::events::{AnomalyKind, DataStream, SshEvent};
use crate::files::{FileProtocol, FsError, SshFileSystem};
use crate::forward::{
    DirectTcpipRequest, ForwardDecision, ForwardedConnection, RemoteForwardDecision,
    RemoteForwardRequest,
};
use crate::persona::{
    ChannelLimit, ChannelNumbering, CloseStep, ForwardReaction, Reaction, Refusal, RequestReply,
    ScpPersona, SftpPersona, StreamlocalForward, wildcard_match,
};
use crate::pipe;
use crate::transfer::FileService;
use crate::wire::{Reader, Writer};

/// Commands kept for the connection's summary, and bytes of them beyond which none is added
/// (every command is reported as an event all the same).
const MAX_SUMMARY_COMMANDS: usize = 1024;
const MAX_SUMMARY_BYTES: usize = 1 << 20;
/// Forwards remembered on a connection, of each kind (and listeners for them).
const MAX_FORWARDS: usize = 64;
/// Times a program whose channel is done with is polled to take what was queued for it.
const MAX_CLOSING_POLLS: u32 = 100_000;

/// Longest entry small writes are joined into while output waits for the client's window.
const PENDING_CHUNK: usize = 32 * 1024;

/// The socket a path names for a server whose working directory is `/`, as far as that can
/// be told from the path: relative ones start there, and `//` and `.` change nothing.
fn socket_name(path: &[u8]) -> Vec<u8> {
    let mut name = Vec::with_capacity(path.len().saturating_add(1));
    for part in path.split(|&b| b == b'/') {
        if !part.is_empty() && part != b"." {
            name.push(b'/');
            name.extend_from_slice(part);
        }
    }
    // A trailing `/` asks for a directory, which a socket is not.
    if path.ends_with(b"/") {
        name.push(b'/');
    }
    name
}

/// The excess a grace of `percent` of the window allows.
fn grace_share(window: u64, percent: u32) -> u64 {
    window.saturating_mul(u64::from(percent)) / 100
}

/// Queues output, joining it to the last entry of the same stream: a session writing a byte
/// at a time to a client that opens no window costs the bytes, not an entry for each.
fn append_pending(pending: &mut VecDeque<(bool, BytesMut)>, stderr: bool, data: &[u8]) {
    match pending.back_mut() {
        Some((e, last)) if *e == stderr && last.len() < PENDING_CHUNK => {
            last.extend_from_slice(data);
        }
        _ => pending.push_back((stderr, BytesMut::from(data))),
    }
}

type Slot = Arc<Mutex<Option<BoxFuture<'static, ExitStatus>>>>;

/// A channel's session or relay. When the client closes, or the connection ends, its input
/// ends, it takes what was queued for it and it is dropped there and then: an upload is on
/// record, whole or as far as it got, before anything that follows the close, such as a new
/// channel with the same number.
pub(crate) struct Program {
    abort: AbortHandle,
    future: Slot,
    closing: Closing,
    /// Whether a write nobody takes ends it, as `SIGPIPE` ends a process. The engine's
    /// SFTP service is not one: it ends on the end of its input.
    breaks: bool,
}

/// The side of a [`Program`] that the connection polls.
struct Running(Slot);

impl Future for Running {
    type Output = ExitStatus;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<ExitStatus> {
        let mut slot = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let status = match slot.as_mut() {
            Some(future) => std::task::ready!(future.as_mut().poll(cx)),
            None => ExitStatus::None,
        };
        // What a program holds goes as soon as it ends.
        *slot = None;
        Poll::Ready(status)
    }
}

impl Program {
    /// The handle the channel keeps, and the future the connection polls (`None` once the
    /// program was stopped).
    fn new(
        future: BoxFuture<'static, ExitStatus>,
        closing: Closing,
        breaks: bool,
    ) -> (Self, impl Future<Output = Option<ExitStatus>> + Send) {
        let (abort, registration) = AbortHandle::new_pair();
        let future: Slot = Arc::new(Mutex::new(Some(future)));
        let running = Abortable::new(Running(Arc::clone(&future)), registration);
        let program = Self {
            abort,
            future,
            closing,
            breaks,
        };
        (program, async move { running.await.ok() })
    }

    /// From here on the client takes nothing: what the program writes is thrown away, and
    /// `watcher` is told of the first such write.
    fn discard_output(&self, watcher: Arc<Notify>) {
        self.closing.set_watched(watcher);
    }

    /// Whether a write after [`Program::discard_output`] has ended the program.
    fn broken(&self) -> bool {
        self.breaks && self.closing.written()
    }

    /// Lets the program take what was queued for it, and drops it. Its input must have been
    /// ended already, so that there is no new input to wait for. It is polled until it
    /// returns, at most [`MAX_CLOSING_POLLS`] times and for `within` at most: the time only
    /// counts for one that waits for something else.
    pub(crate) async fn wind_down(self, within: Duration) {
        self.closing.set();
        // Aborted first: the connection wakes and lets go of its side.
        self.abort.abort();
        let taken = self
            .future
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(mut future) = taken else {
            return;
        };
        let mut polls = 0u32;
        let driven = std::future::poll_fn(move |cx| {
            polls = polls.saturating_add(1);
            if polls > MAX_CLOSING_POLLS {
                return Poll::Ready(());
            }
            future.as_mut().poll(cx).map(drop)
        });
        // Dropped with the program in it, finished or not.
        let _ = tokio::time::timeout(within, driven).await;
    }
}

/// What a `direct-tcpip` open names, read as far as it can be.
struct DirectTarget<'a> {
    host: &'a [u8],
    port: u32,
    originator: &'a [u8],
    originator_port: u32,
    /// The message stops before its last field.
    cut: bool,
}

/// A name a client gave, as it is recorded: its first `max` bytes
/// (`limits.max_recorded_name`), lossy.
fn recorded(name: &[u8], max: usize) -> String {
    String::from_utf8_lossy(name.get(..max).unwrap_or(name)).into_owned()
}

impl<'a> DirectTarget<'a> {
    fn read(r: &mut Reader<'a>) -> Self {
        let host = r.string().ok();
        let port = host.and_then(|_| r.u32().ok());
        let originator = port.and_then(|_| r.string().ok());
        let originator_port = originator.and_then(|_| r.u32().ok());
        Self {
            host: host.unwrap_or_default(),
            port: port.unwrap_or(0),
            originator: originator.unwrap_or_default(),
            originator_port: originator_port.unwrap_or(0),
            cut: originator_port.is_none(),
        }
    }

    /// The record of it, its names cut at `max` bytes.
    fn event(&self, accepted: bool, max: usize) -> SshEvent {
        SshEvent::DirectTcpip {
            host: recorded(self.host, max),
            port: self.port,
            originator: recorded(self.originator, max),
            originator_port: self.originator_port,
            accepted,
        }
    }
}

/// A remote forward granted on the connection.
pub(crate) struct GrantedForward {
    /// The address the client asked for.
    pub address: String,
    /// The port, as reported to the client.
    pub port: u32,
    /// Channel numbers its listeners hold.
    pub numbers: Vec<u32>,
}

/// A socket path a forward was granted for.
pub(crate) struct GrantedSocket {
    pub path: Vec<u8>,
    /// The channel numbers its listener holds; `None` once cancelled.
    pub numbers: Option<Vec<u32>>,
}

/// A remote forward granted with a supply of connections from the caller.
pub(crate) struct RemoteListener {
    pub address: String,
    pub port: u32,
    pub rx: mpsc::Receiver<ForwardedConnection>,
}

/// A session the engine serves itself.
enum Internal {
    Sftp(SftpPersona, Arc<FileService>),
    Scp(
        ScpPersona,
        Arc<FileService>,
        Result<crate::scp::ScpCommand, crate::scp::Unserved>,
        Vec<u8>,
    ),
}

/// Relays a channel to a caller-supplied stream until both directions have ended: as with
/// any stream, one may be closed and the other go on for as long as it likes. `refused`
/// is another writer of the same channel, for the direction towards the stream.
async fn relay(
    stream: BoxedIo,
    mut from_client: ChannelReader,
    mut to_client: ChannelWriter,
    mut refused: ChannelWriter,
) {
    let closing = to_client.closing();
    let (mut rd, mut wr) = tokio::io::split(stream);
    let upstream = async move {
        if tokio::io::copy(&mut from_client, &mut wr).await.is_err() {
            refused.mark(FarEnd::Refuses).await;
        }
        let _ = wr.shutdown().await;
    };
    let downstream = async move {
        let _ = tokio::io::copy(&mut rd, &mut to_client).await;
        to_client.mark(FarEnd::Ended).await;
        let _ = to_client.shutdown().await;
    };
    tokio::pin!(upstream);
    tokio::pin!(downstream);
    let (mut up_done, mut down_done) = (false, false);
    std::future::poll_fn(|cx| {
        if !up_done && upstream.as_mut().poll(cx).is_ready() {
            up_done = true;
        }
        if !down_done && downstream.as_mut().poll(cx).is_ready() {
            down_done = true;
        }
        // Once the client is gone, the far end gets what it sent and is not waited for.
        if up_done && (down_done || closing.is_set()) {
            return Poll::Ready(());
        }
        Poll::Pending
    })
    .await;
}

/// Asks the caller's policy about a `direct-tcpip` channel, within `ms`.
async fn ask_direct(
    policy: Arc<dyn crate::forward::ForwardPolicy>,
    request: DirectTcpipRequest,
    ms: u64,
) -> ForwardDecision {
    tokio::time::timeout(Duration::from_millis(ms), policy.direct_tcpip(&request))
        .await
        .unwrap_or(ForwardDecision::Persona)
}

/// Asks the caller's policy about a `tcpip-forward` request, within `ms`.
async fn ask_remote(
    policy: Arc<dyn crate::forward::ForwardPolicy>,
    request: RemoteForwardRequest,
    ms: u64,
) -> RemoteForwardDecision {
    tokio::time::timeout(Duration::from_millis(ms), policy.tcpip_forward(&request))
        .await
        .unwrap_or(RemoteForwardDecision::Persona)
}

/// The next connection on any listener: `(listener index, connection or end of supply)`.
pub(crate) async fn next_forwarded(
    listeners: &mut [RemoteListener],
) -> (usize, Option<ForwardedConnection>) {
    std::future::poll_fn(|cx| {
        for (i, l) in listeners.iter_mut().enumerate() {
            if let std::task::Poll::Ready(c) = l.rx.poll_recv(cx) {
                return std::task::Poll::Ready((i, c));
            }
        }
        std::task::Poll::Pending
    })
    .await
}

/// What a channel is.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ChannelKind {
    Session,
    /// Accepted forwarding channel whose data is captured and discarded.
    ForwardSink {
        captured: usize,
    },
    /// Forwarding channel relayed to a caller-supplied stream (`direct-tcpip` handed over,
    /// or a `forwarded-tcpip` channel the engine opened).
    Relay {
        captured: usize,
    },
}

/// One open channel.
pub(crate) struct Channel {
    /// Which channel of the connection this is, counting from 1. Its number may have been
    /// another's before, and what that one's program still sends is told apart by this.
    pub serial: u32,
    pub peer: u32,
    pub kind: ChannelKind,
    /// Bytes we may still send.
    pub remote_window: u64,
    pub remote_max_packet: u32,
    /// Bytes the client may still send.
    pub local_window: u64,
    pub consumed: Arc<Consumed>,
    pub consumed_acked: u64,
    /// The most window the channel has been given.
    pub window_max: u64,
    /// Bytes sent beyond the window since the last packet that fitted
    /// (`connection.window_overrun`).
    pub excess: u64,
    /// Bytes handed to the program's input or to the relay.
    pub delivered: u64,
    /// The client sent data on a relay whose far end was gone.
    pub unwanted: bool,
    /// The far end of a relay has nothing more to send.
    pub far_ended: bool,
    /// Bytes of input not kept because more waited, unread, than the channel may hold.
    /// Once there are any, nothing more is kept: what is read is a prefix of what was sent.
    pub dropped: u64,
    pub stdin: Option<pipe::Sender>,
    pub signals: Option<mpsc::Sender<SessionSignal>>,
    pub pty: Option<PtyRequest>,
    pub env: Vec<(String, String)>,
    pub started: bool,
    /// Whether `subsystem` started it.
    pub subsystem: bool,
    pub program: Option<Program>,
    /// The client sent `eow@openssh.com` (`session.eow_stops_output`): standard output goes
    /// nowhere and no EOF follows.
    pub stdout_refused: bool,
    /// Whether the next write to it ends the program: a pipe, not a terminal.
    pub stdout_breaks: bool,
    /// Such a write has happened.
    pub stdout_broken: bool,
    /// Output waiting for the client's window: `(standard error, bytes)`, small writes
    /// joined (see [`append_pending`]).
    pub pending: VecDeque<(bool, BytesMut)>,
    pub pending_bytes: usize,
    pub exit: Option<ExitStatus>,
    pub finished: bool,
    /// The program's end went to the client ahead of output still held
    /// (`session.exit_status_before_held_output`).
    pub reported: bool,
    /// The close sequence drawn when it did.
    pub sequence: Option<Vec<CloseStep>>,
    pub eof_sent: bool,
    /// How the program ended, said before it returned (`ChannelWriter::exit`).
    pub early_exit: Option<ExitStatus>,
    /// It was said before the program's output ended: it is sent before EOF.
    pub exit_before_eof: bool,
    /// The client was told how the program ended.
    pub exit_sent: bool,
    pub close_sent: bool,
    pub close_received: bool,
    /// The client sent CHANNEL_EOF.
    pub client_eof: bool,
    /// Time from the session's start to the client's CHANNEL_EOF, when it came after it.
    pub client_eof_after: Option<Duration>,
    /// When the backend (or the engine's own service) was started.
    pub started_at: Option<tokio::time::Instant>,
    /// When output was last taken from the program, and whether that was so shortly before
    /// its end that the two raced (`CloseOrder::output_at_end`).
    pub last_output: Option<tokio::time::Instant>,
    pub output_at_end: bool,
    /// A `forwarded-tcpip` channel we opened, waiting for the client's confirmation.
    pub awaiting_confirmation: Option<PendingOpen>,
}

/// A `forwarded-tcpip` channel the engine opened and the client has not answered yet.
pub(crate) struct PendingOpen {
    /// The stream to relay once confirmed.
    pub stream: BoxedIo,
    /// The channel type, as the answer is recorded.
    pub request: &'static str,
    /// Forward address and port it arrived at.
    pub address: String,
    pub port: u32,
}

const ORIGINAL_COMMAND: &str = "SSH_ORIGINAL_COMMAND";

/// Longest the file system may take over a socket path, without `sftp.limits`.
const SOCKET_CHECK_MS: u64 = 10_000;

/// Bytes held between the two channels of a looped socket connection.
const LOOP_BUFFER: usize = 64 * 1024;

/// Whether the user could bind a socket at the absolute `path`, from `stat` alone.
async fn could_bind(fs: &dyn SshFileSystem, ctx: &crate::files::FileContext, path: &str) -> bool {
    if !matches!(fs.stat(ctx, path, false).await, Err(FsError::NotFound)) {
        return false;
    }
    let parent = match path.rfind('/') {
        Some(0) | None => "/",
        Some(i) => path.get(..i).unwrap_or("/"),
    };
    let Ok(dir) = fs.stat(ctx, parent, true).await else {
        return false;
    };
    let home = fs.home(ctx).await;
    let user = fs.stat(ctx, &home, true).await.ok().and_then(|a| a.uid);
    let mode = dir.permissions.unwrap_or(0);
    // Group permissions are not judged.
    dir.is_dir()
        && (user == Some(0)
            || (user.is_some() && dir.uid == user && mode & 0o200 != 0)
            || mode & 0o002 != 0)
}

impl Channel {
    /// A forwarding channel the engine asked the client to open.
    fn opened_by_us(serial: u32, window: u32, pending: PendingOpen) -> Self {
        Channel {
            serial,
            peer: 0,
            kind: ChannelKind::Relay { captured: 0 },
            remote_window: 0,
            remote_max_packet: 0,
            local_window: u64::from(window),
            consumed: Arc::new(Consumed::default()),
            consumed_acked: 0,
            window_max: u64::from(window),
            excess: 0,
            delivered: 0,
            dropped: 0,
            unwanted: false,
            far_ended: false,
            stdin: None,
            signals: None,
            pty: None,
            env: Vec::new(),
            started: false,
            subsystem: false,
            program: None,
            pending: VecDeque::new(),
            pending_bytes: 0,
            exit: None,
            finished: false,
            reported: false,
            sequence: None,
            eof_sent: false,
            early_exit: None,
            exit_before_eof: false,
            exit_sent: false,
            close_sent: false,
            close_received: false,
            client_eof: false,
            client_eof_after: None,
            started_at: None,
            last_output: None,
            output_at_end: false,
            stdout_refused: false,
            stdout_breaks: false,
            stdout_broken: false,
            awaiting_confirmation: Some(pending),
        }
    }

    /// Ends the input of the channel's program and hands it over, to be wound down.
    pub(crate) fn end_input(&mut self) -> Option<Program> {
        self.stdin = None;
        self.signals = None;
        self.program.take()
    }

    /// The status of a session whose program returned while its output still waits for the
    /// client, so that its end has not been reported.
    pub(crate) fn unreported_end(&self) -> Option<ExitStatus> {
        let ended = !self.finished && !self.reported && self.kind == ChannelKind::Session;
        self.exit.clone().filter(|_| ended)
    }
}

fn refusal_msg(peer: u32, r: &Refusal) -> Vec<u8> {
    let mut w = Writer::message(msg::CHANNEL_OPEN_FAILURE);
    w.u32(peer).u32(r.code).str(&r.description).str(&r.language);
    w.into_vec()
}

impl Session {
    /// The number for a new channel (`connection.channel_numbering`), held numbers left out.
    fn take_number(&mut self) -> u32 {
        let used = |s: &Self, n: u32| s.channels.contains_key(&n) || s.held_numbers.contains(&n);
        let from = match self.persona.connection.channel_numbering {
            ChannelNumbering::LowestFree => 0,
            ChannelNumbering::Sequential => self.next_channel,
        };
        // Numbers in use are bounded by the channel and forward limits.
        let number = (from..=u32::MAX).find(|n| !used(self, *n)).unwrap_or(0);
        self.next_channel = number.wrapping_add(1);
        number
    }

    /// Takes `count` numbers for listeners.
    fn hold_numbers(&mut self, count: u32) -> Vec<u32> {
        (0..count)
            .map(|_| {
                let number = self.take_number();
                self.held_numbers.insert(number);
                number
            })
            .collect()
    }

    /// The open channels `max_channels` counts against one of type `kind`.
    fn limited_channels(&self, kind: &str) -> u32 {
        let open = match self.persona.connection.max_channels_scope {
            ChannelLimit::All => self.channels.len(),
            ChannelLimit::Sessions if kind == "session" => self
                .channels
                .values()
                .filter(|c| matches!(c.kind, ChannelKind::Session))
                .count(),
            ChannelLimit::Sessions => 0,
        };
        u32::try_from(open).unwrap_or(u32::MAX)
    }

    pub(crate) async fn on_connection_message(&mut self, m: u8, payload: Vec<u8>) -> Flow {
        let mut r = Reader::new(&payload);
        let _ = r.u8();
        match m {
            msg::GLOBAL_REQUEST => self.on_global_request(r).await,
            msg::REQUEST_SUCCESS | msg::REQUEST_FAILURE => {
                self.keepalive_answered();
                Ok(())
            }
            msg::CHANNEL_OPEN => self.on_channel_open(r).await,
            msg::CHANNEL_OPEN_CONFIRMATION | msg::CHANNEL_OPEN_FAILURE => {
                let id = r.u32().ok();
                let pending = id.is_some_and(|id| {
                    self.channels
                        .get(&id)
                        .is_some_and(|c| c.awaiting_confirmation.is_some())
                });
                let named = &self.persona.violations.unknown_channel_by_message;
                match id {
                    Some(id) if pending => self.on_open_answer(id, m, r),
                    Some(id) if !self.channels.contains_key(&id) && named.contains_key(&m) => {
                        self.unknown_channel(id, m).await
                    }
                    _ => {
                        let v = &self.persona.violations;
                        let reaction = v
                            .unexpected_by_message
                            .get(&m)
                            .unwrap_or(&v.unexpected_message)
                            .clone();
                        self.current_channel = id;
                        self.react(
                            AnomalyKind::UnexpectedMessage,
                            reaction,
                            "open confirmation for a channel we never opened".into(),
                        )
                        .await
                    }
                }
            }
            _ => {
                let Ok(id) = r.u32() else {
                    return self.malformed("channel message").await;
                };
                if !self.channels.contains_key(&id) {
                    if matches!(m, msg::CHANNEL_DATA | msg::CHANNEL_EXTENDED_DATA) {
                        self.record_stray_data(id, m, r);
                    }
                    return self.unknown_channel(id, m).await;
                }
                // With both CLOSEs gone by nothing more is read on a channel. After the
                // client's alone, what it sends is read as ever while the server holds
                // the channel for its program (data goes nowhere).
                if m != msg::CHANNEL_CLOSE
                    && self
                        .channels
                        .get(&id)
                        .is_some_and(|c| c.close_received && c.close_sent)
                {
                    if matches!(m, msg::CHANNEL_DATA | msg::CHANNEL_EXTENDED_DATA) {
                        self.record_stray_data(id, m, r);
                    }
                    return Ok(());
                }
                match m {
                    msg::CHANNEL_WINDOW_ADJUST => self.on_window_adjust(id, r).await,
                    msg::CHANNEL_DATA => self.on_data(id, r, false).await,
                    msg::CHANNEL_EXTENDED_DATA => self.on_data(id, r, true).await,
                    msg::CHANNEL_EOF => {
                        self.no_trailing_bytes_after(m, r.remaining()).await?;
                        let mut relay = false;
                        if let Some(ch) = self.channels.get_mut(&id) {
                            ch.stdin = None;
                            ch.client_eof = true;
                            ch.client_eof_after = ch.started_at.map(|t| t.elapsed());
                            relay = matches!(ch.kind, ChannelKind::Relay { .. });
                        }
                        // A relay whose far end has gone was waiting for this.
                        if relay {
                            self.try_finish(id)?;
                        }
                        Ok(())
                    }
                    msg::CHANNEL_CLOSE => {
                        self.no_trailing_bytes_after(m, r.remaining()).await?;
                        self.on_close(id).await
                    }
                    msg::CHANNEL_REQUEST => self.on_channel_request(id, r).await,
                    _ => {
                        // CHANNEL_SUCCESS / CHANNEL_FAILURE: answers to our keep-alives.
                        self.keepalive_answered();
                        Ok(())
                    }
                }
            }
        }
    }

    /// A socket path as it is recorded, or nothing once `limits.max_recorded_sockets` of
    /// them have been.
    fn recorded_socket(&mut self, path: &[u8]) -> Option<String> {
        if self.recorded_sockets >= self.persona.limits.max_recorded_sockets {
            self.unrecorded_sockets = self.unrecorded_sockets.saturating_add(1);
            return None;
        }
        self.recorded_sockets = self.recorded_sockets.saturating_add(1);
        Some(recorded(path, self.persona.limits.max_recorded_name))
    }

    /// A message of this number that cannot be read.
    async fn malformed_of(&mut self, m: u8, what: &str) -> Flow {
        let v = &self.persona.violations;
        let reaction = v
            .malformed_by_message
            .get(&m)
            .unwrap_or(&v.malformed_message)
            .clone();
        self.react(AnomalyKind::MalformedMessage, reaction, what.to_owned())
            .await
    }

    /// A message about a channel that does not exist.
    async fn unknown_channel(&mut self, id: u32, m: u8) -> Flow {
        let v = &self.persona.violations;
        let reaction = v
            .unknown_channel_by_message
            .get(&m)
            .unwrap_or(&v.unknown_channel)
            .clone();
        self.current_channel = Some(id);
        self.react(
            AnomalyKind::UnknownChannel,
            reaction,
            format!("channel {id} (message {m})"),
        )
        .await
    }

    /// As much of data the server does not take as may still be recorded
    /// (`limits.max_refused_capture`, over the connection).
    fn refused_data<'a>(&mut self, data: &'a [u8]) -> &'a [u8] {
        let limit = self.persona.limits.max_refused_capture;
        let kept = limit.saturating_sub(self.refused_captured).min(data.len());
        self.refused_captured = self.refused_captured.saturating_add(kept);
        data.get(..kept).unwrap_or_default()
    }

    /// Records what a data message for a channel that is not open carries.
    fn record_stray_data(&mut self, id: u32, m: u8, mut r: Reader<'_>) {
        if m == msg::CHANNEL_EXTENDED_DATA && r.u32().is_err() {
            return;
        }
        let Ok(data) = r.string() else {
            return;
        };
        let data = self.refused_data(data);
        if !data.is_empty() {
            self.emit(SshEvent::ChannelData {
                channel: id,
                stream: DataStream::Stdin,
                data: data.to_vec(),
                refused: true,
            });
        }
    }

    async fn malformed(&mut self, what: &str) -> Flow {
        self.violation(
            AnomalyKind::MalformedMessage,
            |v| &v.malformed_message,
            what.to_owned(),
        )
        .await
    }

    async fn on_global_request(&mut self, mut r: Reader<'_>) -> Flow {
        let (Ok(name), Ok(want_reply)) = (r.string(), r.bool()) else {
            return self.malformed("GLOBAL_REQUEST").await;
        };
        let mut bad_nul = false;
        let name = self.c_string("a request name", name, &mut bad_nul);
        let name = String::from_utf8_lossy(name).into_owned();
        let data = r.rest().to_vec();
        self.emit(SshEvent::GlobalRequest {
            name: recorded(name.as_bytes(), self.persona.limits.max_recorded_name),
            want_reply,
            data: data.clone(),
        });
        self.no_embedded_nul(bad_nul, "GLOBAL_REQUEST").await?;
        let mut reply = Writer::message(msg::REQUEST_FAILURE);
        let tcpip = matches!(name.as_str(), "tcpip-forward" | "cancel-tcpip-forward");
        let mut fields = Reader::new(&data);
        if tcpip && (fields.string().is_err() || fields.u32().is_err()) {
            self.malformed(&name).await?;
            // Carried on: refused.
            if want_reply {
                self.send(reply.into_vec())?;
            }
            return Ok(());
        }
        let sockets = self.persona.connection.streamlocal_forward;
        let prove = self
            .persona
            .connection
            .hostkeys_announcement
            .as_ref()
            .and_then(|a| a.prove_request.clone());
        match name.as_str() {
            _ if prove.as_deref() == Some(name.as_str()) => {
                if let Some(proofs) = self.prove_host_keys(&name, &data) {
                    reply = Writer::message(msg::REQUEST_SUCCESS);
                    for sig in proofs {
                        reply.string(&sig);
                    }
                }
            }
            "streamlocal-forward@openssh.com" | "cancel-streamlocal-forward@openssh.com"
                if sockets.is_some() =>
            {
                if let Some(policy) = sockets
                    && self.socket_forward(policy, &name, &data).await?
                {
                    reply = Writer::message(msg::REQUEST_SUCCESS);
                }
            }
            "tcpip-forward" | "cancel-tcpip-forward" => {
                let mut d = Reader::new(&data);
                let address = d.string().unwrap_or_default();
                let address = self.c_string("the forward address", address, &mut bad_nul);
                let address = String::from_utf8_lossy(address).into_owned();
                let port = d.u32().unwrap_or(0);
                self.no_embedded_nul(bad_nul, "GLOBAL_REQUEST").await?;
                let policy = self.persona.connection.tcpip_forward.clone();
                let cancel = name == "cancel-tcpip-forward";
                let granted = self
                    .forwards
                    .iter()
                    .position(|f| f.address == address && f.port == port);
                // What was granted, by the persona or the caller's policy, can be given up.
                let persona_accepts =
                    if cancel && (granted.is_some() || policy.cancel_requires_forward) {
                        granted.is_some()
                    } else {
                        policy.reply == RequestReply::Success
                            && (cancel || port == 0 || port >= u32::from(policy.refuse_ports_below))
                    };
                let permitted = self.auth.permits.is_none_or(|p| p.port_forwarding);
                let one_socket = |a: &str| {
                    let listed = policy.listener_channels.as_ref();
                    listed.is_some_and(|l| l.addresses.iter().any(|x| x.address == a))
                };
                let taken = policy.refuse_port_in_use
                    && !cancel
                    && port != 0
                    && self.forwards.iter().any(|f| {
                        f.port == port && (f.address == address || !one_socket(&f.address))
                    });
                let decision = match (
                    cancel,
                    self.handler.forward_policy().filter(|_| permitted),
                    &self.auth.authenticated,
                ) {
                    _ if !permitted || taken => RemoteForwardDecision::Refuse,
                    (false, Some(p), Some((username, principal))) => {
                        let request = RemoteForwardRequest {
                            conn: self.conn.clone(),
                            username: username.clone(),
                            principal: principal.clone(),
                            address: address.clone(),
                            port,
                        };
                        ask_remote(p, request, self.persona.limits.forward_decision_ms).await
                    }
                    _ => RemoteForwardDecision::Persona,
                };
                let (accepted, bound_port, supply) = match decision {
                    RemoteForwardDecision::Persona => (persona_accepts, None, None),
                    RemoteForwardDecision::Refuse => (false, None, None),
                    RemoteForwardDecision::Accept {
                        bound_port,
                        connections,
                    } => (true, bound_port, Some(connections)),
                };
                let max = self.persona.limits.max_recorded_name;
                self.emit(SshEvent::RemoteForward {
                    request: name.clone(),
                    address: recorded(address.as_bytes(), max),
                    port,
                    accepted,
                });
                if accepted {
                    reply = Writer::message(msg::REQUEST_SUCCESS);
                    if cancel {
                        if let Some(i) = granted {
                            let forward = self.forwards.remove(i);
                            for n in forward.numbers {
                                self.held_numbers.remove(&n);
                            }
                        }
                        self.listeners
                            .retain(|l| !(l.address == address && l.port == port));
                        if let Some(p) = self.handler.forward_policy() {
                            p.cancel_tcpip_forward(&self.conn, &address, port);
                        }
                    } else {
                        let mut bound = port;
                        if port == 0 {
                            let assigned = bound_port.map(u64::from).unwrap_or_else(|| {
                                policy.assigned_port_range.map_or(0, |(lo, hi)| {
                                    crate::rng::uniform(
                                        self.env.as_ref(),
                                        u64::from(lo),
                                        u64::from(hi),
                                    )
                                })
                            });
                            bound = u32::try_from(assigned).unwrap_or(0);
                            reply.u32(bound);
                        }
                        // What is remembered can be cancelled, and only that holds
                        // channel numbers.
                        if self.forwards.len() < MAX_FORWARDS {
                            let wanted = policy
                                .listener_channels
                                .as_ref()
                                .map_or(0, |l| l.for_address(&address));
                            let numbers = self.hold_numbers(wanted);
                            self.forwards.push(GrantedForward {
                                address: address.clone(),
                                port: bound,
                                numbers,
                            });
                        }
                        if let Some(rx) = supply
                            && self.listeners.len() < MAX_FORWARDS
                        {
                            self.listeners.push(RemoteListener {
                                address,
                                port: bound,
                                rx,
                            });
                        }
                    }
                }
            }
            other => {
                if other == "no-more-sessions@openssh.com" {
                    self.no_more_sessions = true;
                }
                // A forward all the same: a certificate that forbids them forbids it.
                let forbidden = other == "streamlocal-forward@openssh.com"
                    && self.auth.permits.is_some_and(|p| !p.port_forwarding);
                let listed = &self.persona.connection.global_requests_success;
                if !forbidden && listed.iter().any(|n| n == other) {
                    reply = Writer::message(msg::REQUEST_SUCCESS);
                }
            }
        }
        if want_reply {
            self.send(reply.into_vec())?;
        }
        Ok(())
    }

    /// A socket forward or its cancel, for a persona that grants them: whether it
    /// succeeds. Nothing is bound.
    async fn socket_forward(
        &mut self,
        policy: StreamlocalForward,
        request: &str,
        data: &[u8],
    ) -> Result<bool, super::Stop> {
        let Ok(path) = Reader::new(data).string() else {
            self.malformed(request).await?;
            return Ok(false);
        };
        let mut bad_nul = false;
        let path = self.c_string("the socket path", path, &mut bad_nul);
        self.no_embedded_nul(bad_nul, "GLOBAL_REQUEST").await?;
        let known = self.sockets.iter().position(|s| s.path == path);
        let accepted = if request.starts_with("cancel-") {
            let numbers = known
                .and_then(|i| self.sockets.get_mut(i))
                .and_then(|s| s.numbers.take());
            let granted = numbers.is_some();
            for n in numbers.into_iter().flatten() {
                self.held_numbers.remove(&n);
            }
            // No socket file stays behind for the empty path.
            if granted
                && (policy.rebind_after_cancel || path.is_empty())
                && let Some(i) = known
            {
                self.sockets.remove(i);
            }
            granted
        } else {
            let permitted = self.auth.permits.is_none_or(|p| p.port_forwarding);
            let mut accepted = permitted
                && known.is_none()
                && (!path.is_empty() || policy.grant_empty_path)
                && path.len() <= policy.max_path
                && self.sockets.len() < MAX_FORWARDS;
            // The empty path names no file.
            if accepted && policy.check_path && !path.is_empty() {
                accepted = self.socket_path_free(path).await;
            }
            if accepted {
                let numbers = self.hold_numbers(policy.listener_channels);
                self.sockets.push(GrantedSocket {
                    path: path.to_vec(),
                    numbers: Some(numbers),
                });
            }
            accepted
        };
        let address = self.recorded_socket(path).unwrap_or_default();
        self.emit(SshEvent::RemoteForward {
            request: request.to_owned(),
            address,
            port: 0,
            accepted,
        });
        Ok(accepted)
    }

    /// Whether a socket can be bound at `path` (`streamlocal_forward.check_path`).
    async fn socket_path_free(&mut self, path: &[u8]) -> bool {
        let Some(fs) = self.handler.file_system() else {
            return true;
        };
        let Some((username, principal)) = self.auth.authenticated.clone() else {
            return false;
        };
        let ctx = crate::files::FileContext {
            conn: self.conn.clone(),
            username,
            principal,
            channel: 0,
            protocol: FileProtocol::Sftp,
        };
        let path = String::from_utf8_lossy(path);
        // The server's working directory is `/`.
        let path = if path.starts_with('/') {
            path.into_owned()
        } else {
            format!("/{path}")
        };
        let sftp = self.persona.sftp.as_ref();
        let wait = sftp.map_or(SOCKET_CHECK_MS, |p| p.limits.fs_timeout_ms);
        let check = async {
            match fs.bind_socket(&ctx, &path).await {
                Ok(()) => true,
                Err(FsError::Unsupported) => could_bind(fs.as_ref(), &ctx, &path).await,
                Err(_) => false,
            }
        };
        tokio::time::timeout(Duration::from_millis(wait), check)
            .await
            .unwrap_or(false)
    }

    /// The path of a granted forward that a `direct-streamlocal` open of `path` reaches
    /// (`streamlocal_forward.loop_back`).
    fn looped_socket(&self, path: &[u8]) -> Option<Vec<u8>> {
        let policy = self.persona.connection.streamlocal_forward?;
        let named = socket_name(path);
        let granted = self
            .sockets
            .iter()
            .find(|s| s.numbers.is_some() && socket_name(&s.path) == named);
        granted.filter(|_| policy.loop_back).map(|s| s.path.clone())
    }

    /// The channel to the client for a connection this connection made to its own forward.
    fn open_looped(&mut self, path: &[u8], stream: BoxedIo) -> Flow {
        if self.channels_total >= self.persona.limits.max_channels_total {
            return Ok(());
        }
        let c = &self.persona.connection;
        let (window, max_packet) = (c.forwarding_window(), c.max_packet_size);
        let id = self.take_number();
        self.channels_total = self.channels_total.saturating_add(1);
        self.summary.channels_opened = self.channels_total;
        let mut w = Writer::message(msg::CHANNEL_OPEN);
        w.str("forwarded-streamlocal@openssh.com")
            .u32(id)
            .u32(window)
            .u32(max_packet)
            .string(path)
            .str("");
        let pending = PendingOpen {
            stream,
            request: "forwarded-streamlocal@openssh.com",
            address: self.recorded_socket(path).unwrap_or_default(),
            port: 0,
        };
        let channel = Channel::opened_by_us(self.channels_total, window, pending);
        self.channels.insert(id, channel);
        self.send(w.into_vec())
    }

    async fn on_channel_open(&mut self, mut r: Reader<'_>) -> Flow {
        let (Ok(kind), Ok(peer), Ok(window), Ok(max_packet)) =
            (r.string(), r.u32(), r.u32(), r.u32())
        else {
            return self.malformed("CHANNEL_OPEN").await;
        };
        let mut bad_nul = false;
        let kind = self.c_string("the channel type", kind, &mut bad_nul);
        let kind = String::from_utf8_lossy(kind).into_owned();
        let c = self.persona.connection.clone();
        let open_count = self.limited_channels(&kind);
        // The target of a socket forward is in no other event.
        let socket_path = (kind == "direct-streamlocal@openssh.com")
            .then(|| r.clone().string().ok())
            .flatten()
            .and_then(|path| self.recorded_socket(path));
        let mut event = SshEvent::ChannelOpen {
            channel_type: recorded(kind.as_bytes(), self.persona.limits.max_recorded_name),
            client_channel: peer,
            server_channel: None,
            window,
            max_packet,
            refused: None,
            socket_path,
        };
        let refuse = |s: &mut Self, refusal: &Refusal, mut event: SshEvent| -> Flow {
            if let SshEvent::ChannelOpen { refused, .. } = &mut event {
                *refused = Some(refusal.code);
            }
            s.emit(event);
            s.send(refusal_msg(peer, refusal))
        };
        if kind == "session"
            && self.no_more_sessions
            && let Some(reaction) = c.session_after_no_more_sessions.clone()
        {
            self.emit(event);
            return self
                .react(
                    AnomalyKind::UnexpectedMessage,
                    reaction,
                    "session after no-more-sessions".into(),
                )
                .await;
        }
        if open_count >= c.max_channels
            || self.channels_total >= self.persona.limits.max_channels_total
            || (kind == "session" && self.no_more_sessions)
        {
            // What it asked to reach is recorded all the same, up to a number; the rest
            // are counted.
            if kind == "direct-tcpip" {
                let target = DirectTarget::read(&mut r);
                if self.refused_targets < self.persona.limits.max_refused_targets {
                    self.refused_targets = self.refused_targets.saturating_add(1);
                    self.emit(target.event(false, self.persona.limits.max_recorded_name));
                } else {
                    self.unrecorded_targets = self.unrecorded_targets.saturating_add(1);
                }
            }
            return refuse(self, &c.too_many_channels, event);
        }
        // Here and below: a fault that ends the connection is answered only once what the
        // message asked for has been recorded.
        if bad_nul {
            if self.fault_ends(true, 0) {
                self.emit(event.clone());
            }
            self.no_embedded_nul(bad_nul, "CHANNEL_OPEN").await?;
        }
        let mut close_at_once = false;
        let mut relay_stream: Option<BoxedIo> = None;
        // A forward of this connection that the open reaches, and its end of the pipe.
        let mut loop_to: Option<(Vec<u8>, BoxedIo)> = None;
        let channel_kind = match kind.as_str() {
            "session" => {
                if self.fault_ends(false, r.remaining()) {
                    self.emit(event.clone());
                }
                self.no_trailing_bytes("CHANNEL_OPEN", r.remaining())
                    .await?;
                ChannelKind::Session
            }
            "direct-tcpip" => {
                let read = DirectTarget::read(&mut r);
                let left = r.remaining();
                let target = DirectTarget {
                    host: self.c_string("the host name", read.host, &mut bad_nul),
                    originator: self.c_string("the originator", read.originator, &mut bad_nul),
                    ..read
                };
                let max = self.persona.limits.max_recorded_name;
                let not_taken = target.event(false, max);
                if target.cut || self.fault_ends(bad_nul, left) {
                    self.emit(event.clone());
                    self.emit(not_taken.clone());
                }
                if target.cut {
                    return self.malformed("direct-tcpip").await;
                }
                let host = String::from_utf8_lossy(target.host).into_owned();
                let originator = String::from_utf8_lossy(target.originator).into_owned();
                let (port, originator_port) = (target.port, target.originator_port);
                self.no_trailing_bytes("CHANNEL_OPEN", left).await?;
                self.no_embedded_nul(bad_nul, "CHANNEL_OPEN").await?;
                // Without `permit-port-forwarding` nobody is asked.
                let forbidden = self.auth.permits.is_some_and(|p| !p.port_forwarding);
                let permissions = &self.persona.auth.publickey.certificates.permissions;
                let forbidden = permissions.as_ref().filter(|_| forbidden);
                if let Some(p) = forbidden {
                    self.emit(not_taken);
                    let refusal = p.forwarding_refusal.clone();
                    return refuse(self, &refusal, event);
                }
                // A port no address has: the reference refuses before anything else.
                if port > u32::from(u16::MAX)
                    && let Some(names) = &c.direct_tcpip_names
                {
                    self.emit(not_taken);
                    return refuse(self, &names.bad_port, event);
                }
                let decision = match (self.handler.forward_policy(), &self.auth.authenticated) {
                    (Some(p), Some((username, principal))) => {
                        let request = DirectTcpipRequest {
                            conn: self.conn.clone(),
                            username: username.clone(),
                            principal: principal.clone(),
                            host: host.clone(),
                            port,
                            originator: originator.clone(),
                            originator_port,
                        };
                        ask_direct(p, request, self.persona.limits.forward_decision_ms).await
                    }
                    _ => ForwardDecision::Persona,
                };
                // Left to the persona, a host that does not resolve is refused for that.
                let unresolved = match (&decision, &c.direct_tcpip_names) {
                    (ForwardDecision::Persona, Some(names)) => names.refusal(&host),
                    _ => None,
                };
                if let Some(refusal) = unresolved {
                    self.emit(not_taken);
                    return refuse(self, refusal, event);
                }
                let decision = match decision {
                    ForwardDecision::Persona => match &c.direct_tcpip {
                        ForwardReaction::Refuse { refusal } => ForwardDecision::Refuse {
                            code: refusal.code,
                            description: refusal.description.clone(),
                        },
                        ForwardReaction::AcceptAndDiscard => ForwardDecision::AcceptAndDiscard,
                        ForwardReaction::AcceptAndClose => ForwardDecision::AcceptAndClose,
                    },
                    other => other,
                };
                self.emit(SshEvent::DirectTcpip {
                    host: recorded(host.as_bytes(), max),
                    port,
                    originator: recorded(originator.as_bytes(), max),
                    originator_port,
                    accepted: !matches!(decision, ForwardDecision::Refuse { .. }),
                });
                match decision {
                    ForwardDecision::Refuse { code, description } => {
                        let language = match &c.direct_tcpip {
                            ForwardReaction::Refuse { refusal } if refusal.code == code => {
                                refusal.language.clone()
                            }
                            _ => String::new(),
                        };
                        let refusal = Refusal {
                            code,
                            description,
                            language,
                        };
                        return refuse(self, &refusal, event);
                    }
                    ForwardDecision::Stream(io) => {
                        relay_stream = Some(io);
                        ChannelKind::Relay { captured: 0 }
                    }
                    ForwardDecision::AcceptAndClose => {
                        close_at_once = true;
                        ChannelKind::ForwardSink { captured: 0 }
                    }
                    ForwardDecision::AcceptAndDiscard | ForwardDecision::Persona => {
                        ChannelKind::ForwardSink { captured: 0 }
                    }
                }
            }
            "direct-streamlocal@openssh.com"
                if c.direct_streamlocal.is_some() || c.streamlocal_forward.is_some() =>
            {
                // A server that knows the type reads all of it before it decides.
                let path = r.string().ok();
                let originator = path.and_then(|_| r.string().ok());
                let port = originator.and_then(|_| r.u32().ok());
                let left = r.remaining();
                let path = path.unwrap_or_default();
                let path = self
                    .c_string("the socket path", path, &mut bad_nul)
                    .to_vec();
                let originator = originator.unwrap_or_default();
                self.c_string("the originator", originator, &mut bad_nul);
                if port.is_none() || self.fault_ends(bad_nul, left) {
                    self.emit(event.clone());
                }
                if port.is_none() {
                    return self.malformed("direct-streamlocal").await;
                }
                self.no_trailing_bytes("CHANNEL_OPEN", left).await?;
                self.no_embedded_nul(bad_nul, "CHANNEL_OPEN").await?;
                let allowed = self.auth.permits.is_none_or(|p| p.port_forwarding);
                let Some(path) = self.looped_socket(&path).filter(|_| allowed) else {
                    let refusal = c.direct_streamlocal.as_ref();
                    return refuse(self, refusal.unwrap_or(&c.unknown_channel_type), event);
                };
                let (near, far) = tokio::io::duplex(LOOP_BUFFER);
                relay_stream = Some(Box::new(near));
                loop_to = Some((path, Box::new(far)));
                ChannelKind::Relay { captured: 0 }
            }
            _ => return refuse(self, &c.unknown_channel_type, event),
        };
        let our_window = match channel_kind {
            ChannelKind::Session => c.initial_window_size,
            _ => c.forwarding_window(),
        };
        let id = self.take_number();
        self.channels_total = self.channels_total.saturating_add(1);
        self.summary.channels_opened = self.channels_total;
        self.channels.insert(
            id,
            Channel {
                serial: self.channels_total,
                peer,
                kind: channel_kind,
                remote_window: u64::from(window),
                remote_max_packet: max_packet,
                local_window: u64::from(our_window),
                consumed: Arc::new(Consumed::default()),
                consumed_acked: 0,
                window_max: u64::from(our_window),
                excess: 0,
                delivered: 0,
                dropped: 0,
                unwanted: false,
                far_ended: false,
                stdin: None,
                signals: None,
                pty: None,
                env: Vec::new(),
                started: false,
                subsystem: false,
                program: None,
                pending: VecDeque::new(),
                pending_bytes: 0,
                exit: None,
                finished: false,
                reported: false,
                sequence: None,
                eof_sent: false,
                early_exit: None,
                exit_before_eof: false,
                exit_sent: false,
                close_sent: false,
                close_received: false,
                client_eof: false,
                client_eof_after: None,
                started_at: None,
                last_output: None,
                output_at_end: false,
                stdout_refused: false,
                stdout_breaks: false,
                stdout_broken: false,
                awaiting_confirmation: None,
            },
        );
        if let SshEvent::ChannelOpen { server_channel, .. } = &mut event {
            *server_channel = Some(id);
        }
        self.emit(event);
        // The listening end hears of the connection before the connecting one does.
        if let Some((path, stream)) = loop_to {
            self.open_looped(&path, stream)?;
        }
        let mut w = Writer::message(msg::CHANNEL_OPEN_CONFIRMATION);
        w.u32(peer).u32(id).u32(our_window).u32(c.max_packet_size);
        self.send(w.into_vec())?;
        if let Some(stream) = relay_stream {
            self.start_relay(id, stream);
        }
        if close_at_once {
            if let Some(ch) = self.channels.get_mut(&id) {
                ch.close_sent = true;
                ch.finished = true;
            }
            let mut w = Writer::message(msg::CHANNEL_CLOSE);
            w.u32(peer);
            self.send(w.into_vec())?;
        }
        Ok(())
    }

    async fn on_window_adjust(&mut self, id: u32, mut r: Reader<'_>) -> Flow {
        let Ok(n) = r.u32() else {
            return self
                .malformed_of(msg::CHANNEL_WINDOW_ADJUST, "WINDOW_ADJUST")
                .await;
        };
        self.no_trailing_bytes_after(msg::CHANNEL_WINDOW_ADJUST, r.remaining())
            .await?;
        let mut over = false;
        if let Some(ch) = self.channels.get_mut(&id) {
            let window = ch.remote_window.saturating_add(u64::from(n));
            over = window > u64::from(u32::MAX);
            ch.remote_window = window.min(u64::from(u32::MAX));
        }
        if over && let Some(reaction) = self.persona.violations.window_overflow.clone() {
            self.react(
                AnomalyKind::MalformedMessage,
                reaction,
                format!("window of channel {id} beyond 2^32 - 1"),
            )
            .await?;
        }
        self.pump(id)?;
        self.try_finish(id)
    }

    /// Whether a server with a grace takes this channel's data without reading it: a
    /// session that has not started its program has nowhere to put it.
    fn data_goes_unread(&self, id: u32) -> bool {
        self.persona.connection.window_overrun.is_some()
            && self
                .channels
                .get(&id)
                .is_some_and(|c| c.kind == ChannelKind::Session && !c.started)
    }

    async fn on_data(&mut self, id: u32, mut r: Reader<'_>, extended: bool) -> Flow {
        let message = if extended {
            msg::CHANNEL_EXTENDED_DATA
        } else {
            msg::CHANNEL_DATA
        };
        if self.data_goes_unread(id) {
            self.record_stray_data(id, message, r);
            return Ok(());
        }
        if extended
            && self.channels.get(&id).is_some_and(|c| c.client_eof)
            && let Some(reaction) = self.persona.violations.extended_data_after_eof.clone()
        {
            self.record_stray_data(id, message, r);
            self.current_channel = Some(id);
            return self
                .react(
                    AnomalyKind::UnexpectedMessage,
                    reaction,
                    format!("extended data after EOF on channel {id}"),
                )
                .await;
        }
        if extended && r.u32().is_err() {
            return self.malformed_of(message, "EXTENDED_DATA").await;
        }
        if extended && self.persona.connection.ignore_client_extended_data {
            // Read no further than the type: nothing takes it, and it costs no window.
            if let Ok(data) = r.string() {
                let kept = self.refused_data(data);
                if let Some(event) = self.data_event(id, kept, true) {
                    self.emit(event);
                }
            }
            return Ok(());
        }
        let Ok(data) = r.string() else {
            return self.malformed_of(message, "CHANNEL_DATA").await;
        };
        let left = r.remaining();
        // What was typed is recorded before bytes after it end the connection.
        if left > 0
            && self
                .trailing_reaction(message)
                .is_some_and(Reaction::ends_connection)
            // The connection ends on it: no program is given the data.
            && let Some(event) = self.data_event(id, data, true)
        {
            self.emit(event);
        }
        self.no_trailing_bytes_after(message, left).await?;
        let len = data.len();
        let len64 = u64::try_from(len).unwrap_or(u64::MAX);
        let max_packet =
            usize::try_from(self.persona.connection.max_packet_size).unwrap_or(usize::MAX);
        let overrun = self.persona.connection.window_overrun;
        // With a grace the server drops what it cannot take without a word. After the
        // client's own CLOSE there is nobody to give it to.
        let dropped = (overrun.is_some() && len > max_packet)
            || self.channels.get(&id).is_some_and(|c| c.close_received);
        if dropped {
            let kept = self.refused_data(data);
            if let Some(event) = self.data_event(id, kept, true) {
                self.emit(event);
            }
            return Ok(());
        }
        let over = match (overrun, self.channels.get_mut(&id)) {
            // Beyond the window: taken while the excess stays within the grace.
            (Some(grace), Some(ch)) if len64 > ch.local_window => {
                ch.excess = ch
                    .excess
                    .saturating_add(len64.saturating_sub(ch.local_window));
                ch.local_window = 0;
                ch.excess > grace_share(ch.window_max, grace.grace_percent)
            }
            (Some(_), Some(ch)) => {
                ch.excess = 0;
                false
            }
            (None, Some(ch)) => len64 > ch.local_window || len > max_packet,
            (_, None) => false,
        };
        if over {
            self.current_channel = Some(id);
            // The server does not take it: what was in it is recorded before the reaction.
            let kept = self.refused_data(data);
            if let Some(event) = self.data_event(id, kept, true) {
                self.emit(event);
            }
            self.violation(
                AnomalyKind::WindowExceeded,
                |v| &v.window_exceeded,
                format!("{len} bytes on channel {id}"),
            )
            .await?;
            return Ok(());
        }
        let pipe = u64::from(self.persona.connection.program_input_buffer);
        let Some(ch) = self.channels.get_mut(&id) else {
            return Ok(());
        };
        ch.local_window = ch.local_window.saturating_sub(len64);
        // Whatever the window says, a channel whose program or relay does not read holds no
        // more than a client may send it: its window, a pipe and the grace. A client that
        // goes past its window again and again would otherwise take any amount of memory.
        let share = overrun.map_or(0, |g| grace_share(ch.window_max, g.grace_percent));
        let room = ch.window_max.saturating_add(pipe).saturating_add(share);
        let queued = ch.stdin.as_ref().map_or(0, pipe::Sender::queued);
        let queued = u64::try_from(queued).unwrap_or(u64::MAX);
        let queues = match ch.kind {
            ChannelKind::Session => !extended && ch.started && ch.stdin.is_some(),
            ChannelKind::Relay { .. } => ch.stdin.is_some(),
            ChannelKind::ForwardSink { .. } => false,
        };
        if queues && len > 0 && (ch.dropped > 0 || queued.saturating_add(len64) > room) {
            ch.dropped = ch.dropped.saturating_add(len64);
            let unread = queued.saturating_add(ch.dropped).saturating_sub(pipe);
            let full = overrun.and_then(|g| g.buffer_bytes);
            let kept = self.refused_data(data);
            if let Some(event) = self.data_event(id, kept, true) {
                self.emit(event);
            }
            if full.is_some_and(|limit| unread > limit) {
                self.current_channel = Some(id);
                self.react(
                    AnomalyKind::WindowExceeded,
                    Reaction::Close,
                    format!("{unread} bytes wait on channel {id}"),
                )
                .await?;
            }
            return self.send_window_adjusts();
        }
        let mut unread = false;
        match ch.kind {
            // Costs the client no window: it must not take up room in a queue either.
            _ if len == 0 => {}
            ChannelKind::Session if !extended && ch.started && ch.stdin.is_some() => {
                let delivered = ch.stdin.as_ref().is_some_and(|tx| tx.send(data));
                if delivered {
                    ch.delivered = ch.delivered.saturating_add(len64);
                } else {
                    ch.consumed.bytes.fetch_add(len64, Ordering::Relaxed);
                }
                unread = !delivered;
            }
            ChannelKind::Relay { .. } => {
                let delivered = ch.stdin.as_ref().is_some_and(|tx| tx.send(data));
                if delivered {
                    ch.delivered = ch.delivered.saturating_add(len64);
                } else {
                    ch.consumed.bytes.fetch_add(len64, Ordering::Relaxed);
                }
            }
            // Nobody is reading: count it as consumed so the window keeps moving.
            ChannelKind::Session | ChannelKind::ForwardSink { .. } => {
                ch.consumed.bytes.fetch_add(len64, Ordering::Relaxed);
                unread = true;
            }
        }
        if let Some(event) = self.data_event(id, data, unread) {
            self.emit(event);
        }
        // Data for a relay whose far end is gone: the write fails, and the channel is
        // done with in both directions.
        if len > 0
            && let Some(ch) = self.channels.get_mut(&id)
            && matches!(ch.kind, ChannelKind::Relay { .. })
            && ch.exit.is_some()
        {
            ch.unwanted = true;
            self.try_finish(id)?;
        }
        self.send_window_adjusts()
    }

    /// The record of data the client sent on a channel: all of a session's, and a
    /// forwarding channel's up to the capture limit, which this counts against.
    fn data_event(&mut self, id: u32, data: &[u8], refused: bool) -> Option<SshEvent> {
        let limit = self.persona.limits.max_forward_capture;
        let ch = self.channels.get_mut(&id)?;
        if data.is_empty() {
            return None;
        }
        match &mut ch.kind {
            ChannelKind::Session => Some(SshEvent::ChannelData {
                channel: id,
                stream: DataStream::Stdin,
                data: data.to_vec(),
                refused,
            }),
            ChannelKind::Relay { captured } | ChannelKind::ForwardSink { captured } => {
                let take = limit.saturating_sub(*captured).min(data.len());
                *captured = captured.saturating_add(take);
                let data = data.get(..take).unwrap_or(&[]).to_vec();
                (take > 0).then_some(SshEvent::ForwardData { channel: id, data })
            }
        }
    }

    async fn on_close(&mut self, id: u32) -> Flow {
        let waits = self.persona.connection.session.close_while_running.clone();
        let Some(ch) = self.channels.get_mut(&id) else {
            return Ok(());
        };
        if ch.close_received {
            return Ok(());
        }
        ch.close_received = true;
        let peer = ch.peer;
        let running = ch.kind == ChannelKind::Session
            && ch.exit.is_none()
            && !ch.finished
            && !ch.close_sent
            && ch.program.is_some();
        if let Some(policy) = waits.filter(|_| running) {
            if let Some(signal) = policy.terminal_signal.filter(|_| ch.pty.is_some()) {
                return self.hang_up(id, signal).await;
            }
            // More output than a pipe holds: the program is held up writing it, and the
            // pipe breaks under it at once.
            let pipe = self.persona.connection.program_input_buffer;
            let held_up = pipe > 0
                && u64::try_from(ch.pending_bytes).unwrap_or(u64::MAX) > u64::from(pipe)
                && ch.program.as_ref().is_some_and(|p| p.breaks);
            if let Some(signal) = policy.broken_pipe_signal.filter(|_| held_up) {
                return self.hang_up(id, signal).await;
            }
            // The program's input ends and nobody takes its output. CLOSE is answered when
            // it has ended (`backend_finished`), or when it next writes
            // (`end_broken_programs`); until then its channel still takes requests.
            ch.stdin = None;
            ch.pending.clear();
            ch.pending_bytes = 0;
            if let Some(program) = &ch.program {
                program.discard_output(Arc::clone(&self.notify));
            }
            return Ok(());
        }
        let reply = !ch.close_sent;
        ch.close_sent = true;
        let ended = ch.unreported_end();
        let program = ch.end_input();
        if reply {
            let mut w = Writer::message(msg::CHANNEL_CLOSE);
            w.u32(peer);
            self.send(w.into_vec())?;
        }
        if let Some(program) = program {
            // The client has its answer before the program winds down.
            self.flush().await?;
            program.wind_down(self.close_grace()).await;
        }
        self.channels.remove(&id);
        if let Some(status) = ended {
            self.emit(SshEvent::SessionEnded {
                channel: id,
                status,
            });
        }
        Ok(())
    }

    /// Ends a session the client has closed while its program ran: its terminal goes, or
    /// its pipe breaks, and the client hears that the program was ended by `signal`.
    async fn hang_up(&mut self, id: u32, signal: String) -> Flow {
        let Some(ch) = self.channels.get_mut(&id) else {
            return Ok(());
        };
        let program = ch.end_input();
        ch.close_sent = true;
        ch.finished = true;
        ch.pending.clear();
        ch.pending_bytes = 0;
        let peer = ch.peer;
        let status = ExitStatus::Signal {
            name: signal,
            core_dumped: false,
            message: String::new(),
        };
        self.send_end(peer, &status)?;
        if let Some(program) = program {
            self.flush().await?;
            program.wind_down(self.close_grace()).await;
        }
        self.channels.remove(&id);
        self.emit(SshEvent::SessionEnded {
            channel: id,
            status,
        });
        Ok(())
    }

    /// Ends the sessions whose client has closed them and whose program has since written:
    /// a write nobody takes ends a process there and then, not when it would have returned.
    pub(crate) async fn end_broken_programs(&mut self) -> Flow {
        let waits = &self.persona.connection.session.close_while_running;
        let Some(signal) = waits.as_ref().and_then(|w| w.broken_pipe_signal.clone()) else {
            return Ok(());
        };
        let broken: Vec<u32> = self
            .channels
            .iter()
            .filter(|(_, c)| {
                c.close_received && !c.close_sent && c.program.as_ref().is_some_and(Program::broken)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in broken {
            self.hang_up(id, signal.clone()).await?;
        }
        // Programs that wrote what the client no longer takes (`eow@openssh.com`).
        let refused: Vec<u32> = self
            .channels
            .iter()
            .filter(|(_, c)| {
                c.stdout_broken && !c.close_received && c.exit.is_none() && c.program.is_some()
            })
            .map(|(id, _)| *id)
            .collect();
        for id in refused {
            let Some(ch) = self.channels.get_mut(&id) else {
                continue;
            };
            let program = ch.end_input();
            ch.exit = Some(ExitStatus::Signal {
                name: signal.clone(),
                core_dumped: false,
                message: String::new(),
            });
            self.try_finish(id)?;
            if let Some(program) = program {
                self.flush().await?;
                program.wind_down(self.close_grace()).await;
            }
        }
        Ok(())
    }

    /// `exit-status` or `exit-signal`, then CLOSE: the end of a session the client has
    /// already closed.
    fn send_end(&mut self, peer: u32, status: &ExitStatus) -> Flow {
        if let Some(message) = exit_message(peer, status) {
            self.send(message)?;
        }
        let mut w = Writer::message(msg::CHANNEL_CLOSE);
        w.u32(peer);
        self.send(w.into_vec())
    }

    /// Whether channel output waits for the key exchange to end (`rekey.serve_during_kex`).
    fn output_held_by_kex(&self) -> bool {
        self.persona.rekey.serve_during_kex
            && self.first_kex_done
            && (self.out_kex_active || self.kex.client_in_kex())
    }

    /// Sends what waited for the key exchange to end.
    pub(crate) fn resume_output(&mut self) -> Flow {
        let ids: Vec<u32> = self.channels.keys().copied().collect();
        for id in ids {
            self.pump(id)?;
            self.try_finish(id)?;
        }
        Ok(())
    }

    fn close_grace(&self) -> Duration {
        Duration::from_millis(self.persona.limits.close_grace_ms)
    }

    /// The connection is over: every program still running takes what was queued for it
    /// and goes, all at once.
    pub(crate) async fn end_programs(&mut self) {
        let grace = self.close_grace();
        let mut ended = Vec::new();
        let mut programs = Vec::new();
        for (id, ch) in &mut self.channels {
            ended.extend(ch.unreported_end().map(|status| (*id, status)));
            programs.extend(ch.end_input().map(|p| p.wind_down(grace)));
        }
        futures::future::join_all(programs).await;
        for (channel, status) in ended {
            self.emit(SshEvent::SessionEnded { channel, status });
        }
    }

    /// What a channel request gets for `left` bytes after its last field: `false` when it is
    /// only refused.
    async fn request_end(&mut self, request: &str, left: usize) -> Result<bool, super::Stop> {
        let refused = &self.persona.violations.trailing_bytes_refused_requests;
        if left > 0 && refused.iter().any(|r| r == request) {
            return Ok(false);
        }
        self.no_trailing_bytes("CHANNEL_REQUEST", left).await?;
        Ok(true)
    }

    async fn on_channel_request(&mut self, id: u32, mut r: Reader<'_>) -> Flow {
        let (Ok(request), Ok(want_reply)) = (r.string(), r.bool()) else {
            return self.malformed("CHANNEL_REQUEST").await;
        };
        let mut bad_nul = false;
        let request = self.c_string("a request name", request, &mut bad_nul);
        let request = String::from_utf8_lossy(request).into_owned();
        // Whatever becomes of the message, one record says what it asked for, also when it
        // ends the connection.
        let outcome = self.channel_request(id, &request, r, bad_nul).await;
        let success = matches!(outcome, Ok(Some(true)));
        let session_policy = &self.persona.connection.session;
        let (start_delay, window_on_start) =
            (session_policy.start_delay, session_policy.window_on_start);
        let starts = matches!(request.as_str(), "shell" | "exec" | "subsystem");
        if success && starts {
            let wait = self.pick_duration(start_delay);
            if wait.is_zero() {
                // Each start gets a poll of its own all the same: the braces of its
                // command may have been much work.
                tokio::task::yield_now().await;
            }
            pause(wait).await;
        }
        self.emit(SshEvent::ChannelRequest {
            channel: id,
            request: recorded(request.as_bytes(), self.persona.limits.max_recorded_name),
            want_reply,
            success,
        });
        if outcome?.is_none() {
            return Ok(());
        }
        if success
            && starts
            && let Some(extra) = window_on_start
            && let Some(ch) = self.channels.get_mut(&id)
        {
            ch.local_window = ch.local_window.saturating_add(u64::from(extra));
            ch.window_max = ch.window_max.saturating_add(u64::from(extra));
            let mut w = Writer::message(msg::CHANNEL_WINDOW_ADJUST);
            w.u32(ch.peer).u32(extra);
            self.send(w.into_vec())?;
        }
        // Nothing follows the server's own CLOSE, not even the answer to a request.
        if want_reply
            && let Some(ch) = self.channels.get(&id)
            && !ch.close_sent
        {
            let mut w = Writer::message(if success {
                msg::CHANNEL_SUCCESS
            } else {
                msg::CHANNEL_FAILURE
            });
            w.u32(ch.peer);
            self.send(w.into_vec())?;
        }
        // What `eow@openssh.com` leaves to be said comes after the answer to it.
        if request == "eow@openssh.com" {
            self.try_finish(id)?;
        }
        Ok(())
    }

    /// The client takes no more standard output (`session.eow_stops_output`).
    fn refuse_stdout(&mut self, id: u32) {
        let Some(ch) = self.channels.get_mut(&id) else {
            return;
        };
        if ch.stdout_refused {
            return;
        }
        ch.stdout_refused = true;
        ch.stdout_breaks = ch.program.is_some() && ch.exit.is_none() && ch.pty.is_none();
        ch.pending.retain(|(stderr, _)| *stderr);
        ch.pending_bytes = ch
            .pending
            .iter()
            .fold(0, |n, (_, data)| n.saturating_add(data.len()));
    }

    /// Does what a channel request asks: whether it succeeded, or `None` for a message
    /// that could not be read, which gets no reply.
    async fn channel_request(
        &mut self,
        id: u32,
        request: &str,
        mut r: Reader<'_>,
        mut bad_nul: bool,
    ) -> Result<Option<bool>, super::Stop> {
        self.no_embedded_nul(bad_nul, "CHANNEL_REQUEST").await?;
        let session_policy = self.persona.connection.session.clone();
        let channel = self.channels.get(&id);
        let is_session = channel.is_some_and(|c| c.kind == ChannelKind::Session);
        let running = channel.is_some_and(|c| c.started);
        let has_pty = channel.is_some_and(|c| c.pty.is_some());
        // The program has ended, though its channel may still hold output for the client.
        let ended = channel.is_some_and(|c| c.exit.is_some());
        // A request that only a channel without its program takes.
        let late = running
            && session_policy
                .refuse_after_start
                .iter()
                .any(|r| r == request);
        let success = match request {
            _ if !is_session => false,
            _ if late => {
                self.report_unread_request(id, request, r);
                false
            }
            "pty-req" => {
                let (Ok(term), Ok(cols), Ok(rows), Ok(wpx), Ok(hpx), Ok(modes)) =
                    (r.string(), r.u32(), r.u32(), r.u32(), r.u32(), r.string())
                else {
                    self.malformed("pty-req").await?;
                    return Ok(None);
                };
                let term = self.c_string("the terminal type", term, &mut bad_nul);
                let term = String::from_utf8_lossy(term).into_owned();
                let pty = PtyRequest {
                    term,
                    cols,
                    rows,
                    width_px: wpx,
                    height_px: hpx,
                    modes: modes.to_vec(),
                };
                self.emit(SshEvent::PtyRequest {
                    channel: id,
                    term: pty.term.clone(),
                    cols,
                    rows,
                    width_px: wpx,
                    height_px: hpx,
                    modes: pty.modes.clone(),
                });
                self.no_embedded_nul(bad_nul, "pty-req").await?;
                self.request_end(request, r.remaining()).await?;
                if !modes_readable(&pty.modes) {
                    self.malformed("pty-req modes").await?;
                    return Ok(None);
                }
                if has_pty && let Some(reaction) = session_policy.second_pty.clone() {
                    self.react(
                        AnomalyKind::UnexpectedMessage,
                        reaction,
                        format!("second pty-req on channel {id}"),
                    )
                    .await?;
                }
                let ok = session_policy.pty_req == RequestReply::Success
                    && self.auth.permits.is_none_or(|p| p.pty);
                if ok && let Some(ch) = self.channels.get_mut(&id) {
                    ch.pty = Some(pty);
                }
                ok
            }
            "env" => {
                let (Ok(name), Ok(value)) = (r.string(), r.string()) else {
                    self.malformed("env").await?;
                    return Ok(None);
                };
                let name = self.c_string("a variable name", name, &mut bad_nul);
                let name = String::from_utf8_lossy(name).into_owned();
                let value = self.c_string("a variable value", value, &mut bad_nul);
                let value = String::from_utf8_lossy(value).into_owned();
                let limit = self.persona.limits.max_env_per_channel;
                let budget = self.persona.limits.max_env_bytes_per_channel;
                let size = name.len().saturating_add(value.len());
                let room = self.channels.get(&id).is_some_and(|c| {
                    let held = c.env.iter().map(|(n, v)| n.len().saturating_add(v.len()));
                    c.env.len() < limit && held.fold(size, usize::saturating_add) <= budget
                });
                let accepted = room
                    && session_policy
                        .env_accept
                        .iter()
                        .any(|p| wildcard_match(p, &name));
                self.emit(SshEvent::Env {
                    channel: id,
                    name: name.clone(),
                    value: value.clone(),
                    accepted,
                });
                self.no_embedded_nul(bad_nul, "env").await?;
                self.request_end(request, r.remaining()).await?;
                if accepted && let Some(ch) = self.channels.get_mut(&id) {
                    ch.env.push((name, value));
                }
                accepted
            }
            "shell" => {
                self.emit(SshEvent::Shell { channel: id });
                self.request_end(request, r.remaining()).await?;
                self.admit_and_start(id, SessionKind::Shell).await?
            }
            "exec" => {
                let Ok(command) = r.string() else {
                    self.malformed("exec").await?;
                    return Ok(None);
                };
                let command = self.c_string("the command", command, &mut bad_nul);
                let text = String::from_utf8_lossy(command).into_owned();
                self.record_command(command);
                self.emit(SshEvent::Exec {
                    channel: id,
                    command: command.to_vec(),
                    text,
                });
                self.no_embedded_nul(bad_nul, "exec").await?;
                self.request_end(request, r.remaining()).await?;
                let command = command.to_vec();
                self.admit_and_start(id, SessionKind::Exec { command })
                    .await?
            }
            "subsystem" => {
                let Ok(name) = r.string() else {
                    self.malformed("subsystem").await?;
                    return Ok(None);
                };
                let name = self.c_string("the subsystem name", name, &mut bad_nul);
                let name = String::from_utf8_lossy(name).into_owned();
                self.emit(SshEvent::Subsystem {
                    channel: id,
                    name: name.clone(),
                });
                self.no_embedded_nul(bad_nul, "subsystem").await?;
                self.request_end(request, r.remaining()).await?;
                self.admit_and_start(id, SessionKind::Subsystem { name })
                    .await?
            }
            "window-change" => {
                let (Ok(cols), Ok(rows), Ok(wpx), Ok(hpx)) = (r.u32(), r.u32(), r.u32(), r.u32())
                else {
                    self.malformed("window-change").await?;
                    return Ok(None);
                };
                self.emit(SshEvent::WindowChange {
                    channel: id,
                    cols,
                    rows,
                });
                self.request_end(request, r.remaining()).await?;
                self.signal(
                    id,
                    SessionSignal::WindowChange {
                        cols,
                        rows,
                        width_px: wpx,
                        height_px: hpx,
                    },
                );
                true
            }
            "signal" => {
                let name = r.string().unwrap_or_default();
                let name = self.c_string("the signal name", name, &mut bad_nul);
                let name = String::from_utf8_lossy(name).into_owned();
                self.emit(SshEvent::Signal {
                    channel: id,
                    name: name.clone(),
                });
                self.no_embedded_nul(bad_nul, "signal").await?;
                let whole = self.request_end(request, r.remaining()).await?;
                let names = &session_policy.signal_names;
                let taken =
                    whole && !ended && (names.is_empty() || (running && names.contains(&name)));
                if taken {
                    self.signal(id, SessionSignal::Signal { name });
                }
                taken
            }
            "break" => {
                let Ok(millis) = r.u32() else {
                    self.malformed("break").await?;
                    return Ok(None);
                };
                self.request_end(request, r.remaining()).await?;
                let taken = !ended && (!session_policy.break_needs_pty || (running && has_pty));
                taken && self.signal(id, SessionSignal::Break { millis })
            }
            "x11-req" => {
                // RFC 4254 §6.3.1: single connection, protocol, cookie, screen.
                let fields = (r.bool(), r.string(), r.string(), r.u32());
                let (Ok(_), Ok(_), Ok(_), Ok(_)) = fields else {
                    self.malformed("x11-req").await?;
                    return Ok(None);
                };
                self.request_end(request, r.remaining()).await?;
                let permitted = self.auth.permits.is_none_or(|p| p.x11_forwarding);
                let ok = permitted && session_policy.x11_req == RequestReply::Success;
                let policy = &self.persona.auth.publickey.certificates.permissions;
                let text = if permitted {
                    session_policy.x11_refusal_debug.as_ref()
                } else {
                    policy.as_ref().and_then(|p| p.x11_refusal_debug.as_ref())
                };
                if !ok && let Some(text) = text {
                    let mut w = Writer::message(msg::DEBUG);
                    w.bool(false).str(text).str("");
                    self.send(w.into_vec())?;
                }
                ok
            }
            "auth-agent-req@openssh.com" => {
                self.request_end(request, r.remaining()).await?;
                let ok = !(session_policy.agent_once && self.auth.agent_granted)
                    && session_policy.agent_req == RequestReply::Success
                    && self.auth.permits.is_none_or(|p| p.agent_forwarding);
                if ok && !self.auth.agent_granted {
                    // The listening socket stays until the connection ends.
                    self.hold_numbers(session_policy.agent_listener_channels);
                }
                self.auth.agent_granted |= ok;
                ok
            }
            "eow@openssh.com" if session_policy.eow_stops_output => {
                if self.request_end(request, r.remaining()).await? {
                    self.refuse_stdout(id);
                }
                false
            }
            _ if session_policy.read_and_refused.iter().any(|r| r == request) => {
                self.request_end(request, r.remaining()).await?;
                false
            }
            _ => false,
        };
        Ok(Some(success))
    }

    /// Reports what can be read of a request the server does not look at: nothing in it can
    /// end the connection.
    fn report_unread_request(&mut self, id: u32, request: &str, mut r: Reader<'_>) {
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        match request {
            "pty-req" => {
                if let (Ok(term), Ok(cols), Ok(rows), Ok(wpx), Ok(hpx), Ok(modes)) =
                    (r.string(), r.u32(), r.u32(), r.u32(), r.u32(), r.string())
                {
                    self.emit(SshEvent::PtyRequest {
                        channel: id,
                        term: text(term),
                        cols,
                        rows,
                        width_px: wpx,
                        height_px: hpx,
                        modes: modes.to_vec(),
                    });
                }
            }
            "env" => {
                if let (Ok(name), Ok(value)) = (r.string(), r.string()) {
                    self.emit(SshEvent::Env {
                        channel: id,
                        name: text(name),
                        value: text(value),
                        accepted: false,
                    });
                }
            }
            "shell" => self.emit(SshEvent::Shell { channel: id }),
            "exec" => {
                if let Ok(command) = r.string() {
                    self.record_command(command);
                    self.emit(SshEvent::Exec {
                        channel: id,
                        command: command.to_vec(),
                        text: text(command),
                    });
                }
            }
            "subsystem" => {
                if let Ok(name) = r.string() {
                    self.emit(SshEvent::Subsystem {
                        channel: id,
                        name: text(name),
                    });
                }
            }
            "signal" => {
                if let Ok(name) = r.string() {
                    self.emit(SshEvent::Signal {
                        channel: id,
                        name: text(name),
                    });
                }
            }
            _ => {}
        }
    }

    /// Keeps a command for the summary, within its limits.
    fn record_command(&mut self, command: &[u8]) {
        let held = self.summary.commands.iter().map(String::len);
        if self.summary.commands.len() < MAX_SUMMARY_COMMANDS
            && held.sum::<usize>() < MAX_SUMMARY_BYTES
        {
            self.summary
                .commands
                .push(String::from_utf8_lossy(command).into_owned());
        }
    }

    /// Forwards a signal to the backend; whether it was delivered.
    fn signal(&mut self, id: u32, s: SessionSignal) -> bool {
        self.channels
            .get(&id)
            .and_then(|c| c.signals.as_ref())
            .is_some_and(|tx| tx.try_send(s).is_ok())
    }

    /// The engine's own SFTP or SCP service for this request, when the persona and the
    /// handler provide one.
    fn internal_service(
        &self,
        id: u32,
        kind: &SessionKind,
        username: &str,
        principal: &str,
    ) -> Option<Internal> {
        let service = |protocol: FileProtocol, timeout_ms: u64| -> Option<Arc<FileService>> {
            let fs = self.handler.file_system()?;
            Some(Arc::new(FileService {
                fs,
                sink: self.handler.file_sink(),
                handler: Arc::clone(&self.handler),
                ctx: crate::files::FileContext {
                    conn: self.conn.clone(),
                    username: username.to_owned(),
                    principal: principal.to_owned(),
                    channel: id,
                    protocol,
                },
                env: Arc::clone(&self.env),
                timeout: Duration::from_millis(timeout_ms),
                uploads: self.uploads.clone(),
                listings: self.listings.clone(),
                allowance: self.allowance.clone(),
            }))
        };
        match kind {
            SessionKind::Subsystem { name } => {
                let p = self.persona.sftp.as_ref()?;
                if !p.subsystems.iter().any(|s| s == name) {
                    return None;
                }
                let svc = service(FileProtocol::Sftp, p.limits.fs_timeout_ms)?;
                Some(Internal::Sftp(p.clone(), svc))
            }
            SessionKind::Exec { command } => {
                let p = self.persona.scp.as_ref()?;
                let parsed = crate::scp::parse_command(command, p)?;
                let svc = service(FileProtocol::Scp, p.limits.timeout_ms)?;
                Some(Internal::Scp(p.clone(), svc, parsed, command.clone()))
            }
            SessionKind::Shell => None,
        }
    }

    /// What runs when a certificate forces a command, and the command the client asked
    /// for, as sshd puts it in `SSH_ORIGINAL_COMMAND`.
    fn apply_forced_command(&self, kind: SessionKind) -> (SessionKind, Option<String>) {
        let Some(forced) = self.auth.forced_command.as_ref() else {
            return (kind, None);
        };
        let internal_sftp = forced
            .strip_prefix(b"internal-sftp")
            .is_some_and(|rest| matches!(rest.first(), None | Some(b' ' | b'\t')));
        let original = match &kind {
            SessionKind::Exec { command } => Some(String::from_utf8_lossy(command).into_owned()),
            SessionKind::Shell => None,
            SessionKind::Subsystem { name } => {
                let sftp = self.persona.sftp.as_ref();
                let ours = sftp.is_some_and(|p| p.subsystems.iter().any(|s| s == name));
                // An unknown subsystem stays unknown; `internal-sftp` is what was asked.
                if !ours || internal_sftp {
                    return (kind, None);
                }
                None
            }
        };
        let command = forced.clone();
        (SessionKind::Exec { command }, original)
    }

    /// [`Session::start_session`], after whatever the backend does first
    /// (`SessionBackend::admit`).
    async fn admit_and_start(&mut self, id: u32, kind: SessionKind) -> Result<bool, super::Stop> {
        let admission = match (&self.auth.authenticated, self.channels.get(&id)) {
            (Some((username, principal)), Some(ch)) if !ch.started => {
                self.handler.backend().admit(&SessionRequest {
                    conn: self.conn.clone(),
                    principal: principal.clone(),
                    username: username.clone(),
                    channel: id,
                    kind: kind.clone(),
                    pty: ch.pty.clone(),
                    env: ch.env.clone(),
                })
            }
            _ => None,
        };
        if let Some(admission) = admission {
            // The client has the answers to what it asked before, however long this takes.
            self.flush().await?;
            if !admission.await {
                return Ok(false);
            }
        }
        Ok(self.start_session(id, kind))
    }

    /// Hands a session channel to the engine's own file service or to the backend; whether
    /// it was accepted.
    fn start_session(&mut self, id: u32, kind: SessionKind) -> bool {
        let Some((username, principal)) = self.auth.authenticated.clone() else {
            return false;
        };
        let delay = self.pick_duration(self.persona.connection.session.backend_delay);
        if self.channels.get(&id).is_none_or(|c| c.started) {
            return false;
        }
        let (kind, original) = self.apply_forced_command(kind);
        let is_subsystem = matches!(kind, SessionKind::Subsystem { .. });
        let internal = self.internal_service(id, &kind, &username, &principal);
        let Some(ch) = self.channels.get_mut(&id) else {
            return false;
        };
        let tag = ChannelTag {
            number: id,
            serial: ch.serial,
        };
        let (stdin_tx, stdin_rx) = pipe::queue();
        let (sig_tx, sig_rx) = mpsc::channel(16);
        let closing = Closing::default();
        let io = SessionIo {
            stdin: ChannelReader::new(stdin_rx, Arc::clone(&ch.consumed), Arc::clone(&self.notify)),
            stdout: ChannelWriter::new(self.out_tx.clone(), tag, false, closing.clone()),
            stderr: ChannelWriter::new(self.out_tx.clone(), tag, true, closing.clone()),
            signals: sig_rx,
            uploads: self.uploads.clone(),
        };
        let breaks = !matches!(internal, Some(Internal::Sftp(..)));
        let started: Result<BoxFuture<'static, ExitStatus>, crate::backend::BackendRefusal> =
            match internal {
                Some(Internal::Sftp(persona, svc)) => {
                    Ok(Box::pin(crate::sftp::serve(persona, svc, io)))
                }
                Some(Internal::Scp(persona, svc, cmd, raw)) => Ok(Box::pin(async move {
                    crate::scp::serve(persona, svc, cmd, &raw, io).await
                })),
                None => {
                    let mut env = ch.env.clone();
                    if self.auth.forced_command.is_some() {
                        env.retain(|(name, _)| name != ORIGINAL_COMMAND);
                        env.extend(original.map(|c| (ORIGINAL_COMMAND.to_owned(), c)));
                    }
                    let request = SessionRequest {
                        conn: self.conn.clone(),
                        principal,
                        username,
                        channel: id,
                        kind,
                        pty: ch.pty.clone(),
                        env,
                    };
                    self.handler.backend().start(request, io)
                }
            };
        match started {
            Ok(fut) => {
                let (program, running) = Program::new(fut, closing, breaks);
                self.backends.push(Box::pin(async move {
                    pause(delay).await;
                    (tag, running.await)
                }));
                ch.started = true;
                ch.subsystem = is_subsystem;
                ch.started_at = Some(tokio::time::Instant::now());
                ch.program = Some(program);
                ch.stdin = Some(stdin_tx);
                ch.signals = Some(sig_tx);
                true
            }
            Err(_) => false,
        }
    }

    /// Starts relaying a forwarding channel to a caller-supplied stream.
    fn start_relay(&mut self, id: u32, stream: BoxedIo) {
        let Some(ch) = self.channels.get_mut(&id) else {
            return;
        };
        let (stdin_tx, stdin_rx) = pipe::queue();
        let from_client =
            ChannelReader::new(stdin_rx, Arc::clone(&ch.consumed), Arc::clone(&self.notify));
        let tag = ChannelTag {
            number: id,
            serial: ch.serial,
        };
        let closing = Closing::default();
        let to_client = ChannelWriter::new(self.out_tx.clone(), tag, false, closing.clone());
        let refused = ChannelWriter::new(self.out_tx.clone(), tag, false, closing.clone());
        let relayed = Box::pin(async move {
            relay(stream, from_client, to_client, refused).await;
            ExitStatus::None
        });
        let (program, running) = Program::new(relayed, closing, false);
        self.backends
            .push(Box::pin(async move { (tag, running.await) }));
        ch.started = true;
        ch.program = Some(program);
        ch.stdin = Some(stdin_tx);
    }

    /// A connection arrived at a granted remote forward: open a `forwarded-tcpip` channel to
    /// the client; the relay starts when the client confirms it.
    pub(crate) fn open_forwarded(&mut self, listener: usize, conn: ForwardedConnection) -> Flow {
        let Some(l) = self.listeners.get(listener) else {
            return Ok(());
        };
        let (address, port) = (l.address.clone(), l.port);
        let open = self.limited_channels("forwarded-tcpip");
        let c = &self.persona.connection;
        if open >= c.max_channels || self.channels_total >= self.persona.limits.max_channels_total {
            return Ok(());
        }
        let (window, max_packet) = (c.forwarding_window(), c.max_packet_size);
        let id = self.take_number();
        self.channels_total = self.channels_total.saturating_add(1);
        self.summary.channels_opened = self.channels_total;
        let mut w = Writer::message(msg::CHANNEL_OPEN);
        w.str("forwarded-tcpip")
            .u32(id)
            .u32(window)
            .u32(max_packet)
            .str(&address)
            .u32(port)
            .str(&conn.originator)
            .u32(conn.originator_port);
        let pending = PendingOpen {
            stream: conn.stream,
            request: "forwarded-tcpip",
            address,
            port,
        };
        let channel = Channel::opened_by_us(self.channels_total, window, pending);
        self.channels.insert(id, channel);
        self.send(w.into_vec())
    }

    /// The client's answer to a `forwarded-tcpip` channel we opened.
    fn on_open_answer(&mut self, id: u32, m: u8, mut r: Reader<'_>) -> Flow {
        let Some(ch) = self.channels.get_mut(&id) else {
            return Ok(());
        };
        let pending = ch.awaiting_confirmation.take();
        let confirmed = m == msg::CHANNEL_OPEN_CONFIRMATION;
        let parsed = if confirmed {
            match (r.u32(), r.u32(), r.u32()) {
                (Ok(peer), Ok(window), Ok(max_packet)) => Some((peer, window, max_packet)),
                _ => None,
            }
        } else {
            None
        };
        let (request, address, port) = pending.as_ref().map_or_else(
            || ("forwarded-tcpip", String::new(), 0),
            |p| (p.request, p.address.clone(), p.port),
        );
        self.emit(SshEvent::RemoteForward {
            request: request.into(),
            address,
            port,
            accepted: parsed.is_some(),
        });
        match (parsed, pending) {
            (Some((peer, window, max_packet)), Some(PendingOpen { stream, .. })) => {
                if let Some(ch) = self.channels.get_mut(&id) {
                    ch.peer = peer;
                    ch.remote_window = u64::from(window);
                    ch.remote_max_packet = max_packet;
                }
                self.start_relay(id, stream);
                Ok(())
            }
            _ => {
                self.channels.remove(&id);
                Ok(())
            }
        }
    }

    /// The channel a program was started on, unless it has gone: another may have its number.
    fn channel_of(&mut self, tag: ChannelTag) -> Option<&mut Channel> {
        let ch = self.channels.get_mut(&tag.number)?;
        (ch.serial == tag.serial).then_some(ch)
    }

    /// Queues backend output and sends what the client's window allows.
    pub(crate) fn queue_output(&mut self, o: Output) -> Flow {
        let id = o.channel.number;
        let Some(ch) = self.channel_of(o.channel) else {
            return Ok(());
        };
        if let Some(far_end) = o.far_end {
            match far_end {
                FarEnd::Ended => ch.far_ended = true,
                // What the client still sends has nobody to take it.
                FarEnd::Refuses => ch.unwanted = true,
                FarEnd::Exited(status) => {
                    if ch.kind == ChannelKind::Session && ch.early_exit.is_none() {
                        ch.early_exit = Some(status);
                        ch.exit_before_eof = !ch.far_ended;
                    }
                }
            }
            // A session's program said it has no more output (`ChannelWriter::eof`), or how
            // it ended.
            if ch.kind == ChannelKind::Session && (ch.far_ended || ch.early_exit.is_some()) {
                return self.pump(id);
            }
            return self.try_finish(id);
        }
        if ch.stdout_refused && !o.stderr {
            if ch.stdout_breaks && !o.data.is_empty() && !ch.stdout_broken {
                ch.stdout_broken = true;
                // Ended in `end_broken_programs`.
                self.notify.notify_one();
            }
            return Ok(());
        }
        if ch.eof_sent || ch.close_sent || ch.close_received || o.data.is_empty() {
            return Ok(());
        }
        ch.last_output = Some(tokio::time::Instant::now());
        ch.pending_bytes = ch.pending_bytes.saturating_add(o.data.len());
        append_pending(&mut ch.pending, o.stderr, &o.data);
        self.emit(SshEvent::ChannelData {
            channel: id,
            stream: if o.stderr {
                DataStream::Stderr
            } else {
                DataStream::Stdout
            },
            data: o.data.to_vec(),
            refused: false,
        });
        self.pump(id)
    }

    /// Sends pending output within the client's window and packet size.
    fn pump(&mut self, id: u32) -> Flow {
        if self.output_held_by_kex() {
            return Ok(());
        }
        let our_max = usize::try_from(self.persona.connection.max_packet_size).unwrap_or(32_768);
        let mut messages = Vec::new();
        if let Some(ch) = self.channels.get_mut(&id) {
            let chunk_max = usize::try_from(ch.remote_max_packet)
                .unwrap_or(usize::MAX)
                .min(our_max)
                .max(1);
            while ch.remote_window > 0 && !ch.close_sent {
                let Some((stderr, mut data)) = ch.pending.pop_front() else {
                    break;
                };
                let window = usize::try_from(ch.remote_window).unwrap_or(usize::MAX);
                let n = data.len().min(window).min(chunk_max);
                let head = data.split_to(n).freeze();
                if !data.is_empty() {
                    ch.pending.push_front((stderr, data));
                }
                ch.pending_bytes = ch.pending_bytes.saturating_sub(n);
                ch.remote_window = ch
                    .remote_window
                    .saturating_sub(u64::try_from(n).unwrap_or(0));
                let mut w = Writer::message(if stderr {
                    msg::CHANNEL_EXTENDED_DATA
                } else {
                    msg::CHANNEL_DATA
                });
                w.u32(ch.peer);
                if stderr {
                    w.u32(1);
                }
                w.string(&head);
                messages.push(w.into_vec());
            }
            // The EOF and the exit a session's program asked for follow the last of its
            // output, in the order it asked.
            if ch.kind == ChannelKind::Session
                && ch.pending.is_empty()
                && !ch.close_sent
                && !ch.close_received
            {
                if ch.exit_before_eof {
                    say_exit(ch, &mut messages);
                }
                if ch.far_ended && !ch.eof_sent && !ch.stdout_refused {
                    ch.eof_sent = true;
                    let mut w = Writer::message(msg::CHANNEL_EOF);
                    w.u32(ch.peer);
                    messages.push(w.into_vec());
                }
                say_exit(ch, &mut messages);
            }
        }
        for m in messages {
            self.send(m)?;
        }
        Ok(())
    }

    /// Signatures for `hostkeys-prove-00@openssh.com`: one per requested key, over
    /// `string(request) || string(session_id) || string(key)`. `None` (failure) when a key is
    /// not ours or cannot sign.
    fn prove_host_keys(&self, request: &str, data: &[u8]) -> Option<Vec<Vec<u8>>> {
        let session_id = self.session_id.clone()?;
        let announcement = self.persona.connection.hostkeys_announcement.as_ref()?;
        let rsa_alg = announcement
            .rsa_proof_preference
            .iter()
            .find(|a| self.client_host_key_algorithms.contains(a))
            .unwrap_or(&announcement.rsa_proof_fallback)
            .clone();
        let negotiated = self
            .summary
            .negotiated
            .as_ref()
            .map(|n| n.host_key.clone())
            .unwrap_or_default();
        let mut r = Reader::new(data);
        let mut out = Vec::new();
        while !r.is_empty() {
            if out.len() >= 16 {
                return None;
            }
            let blob = r.string().ok()?;
            let key = self
                .handler
                .host_keys()
                .keys()
                .iter()
                .find(|k| k.public_blob() == blob)?;
            let alg = match key.key_type() {
                "ssh-rsa" if negotiated.starts_with("rsa-sha2-") => negotiated.as_str(),
                "ssh-rsa" => rsa_alg.as_str(),
                t => t,
            };
            let mut signed = Writer::new();
            signed.str(request).string(&session_id).string(blob);
            out.push(key.sign(alg, signed.as_slice(), self.env.as_ref()).ok()?);
        }
        Some(out)
    }

    /// Sends WINDOW_ADJUST for channels whose consumption crossed the threshold.
    pub(crate) fn send_window_adjusts(&mut self) -> Flow {
        let c = &self.persona.connection;
        // Half of the window a channel of the kind has, unless the persona says when.
        let half = |window: u32| u64::from(window / 2).max(1);
        let session = c.session.window_on_start.unwrap_or(0);
        let session = half(c.initial_window_size.max(session));
        let forward = half(c.forwarding_window());
        let set = u64::from(c.window_adjust_threshold);
        let by_use = c.adjust_window_by_use;
        let buffer = u64::from(c.program_input_buffer);
        let mut messages = Vec::new();
        for ch in self.channels.values_mut() {
            if ch.close_sent || ch.close_received {
                continue;
            }
            let input_buffer = if ch.kind == ChannelKind::Session {
                buffer
            } else {
                0
            };
            let threshold = match ch.kind {
                _ if set > 0 => set,
                ChannelKind::Session => session,
                _ => forward,
            };
            // What waits in the program's input buffer counts as consumed.
            let read = ch.consumed.read.load(Ordering::Relaxed);
            let buffered = ch.delivered.saturating_sub(read).min(input_buffer);
            let consumed = ch.consumed.bytes.load(Ordering::Relaxed);
            let consumed = consumed.saturating_add(buffered);
            let delta = consumed.saturating_sub(ch.consumed_acked);
            let due = if by_use {
                let used = ch.window_max.saturating_sub(ch.local_window);
                delta > 0 && (used >= threshold || ch.local_window < ch.window_max / 2)
            } else {
                delta >= threshold
            };
            if due {
                let n = u32::try_from(delta).unwrap_or(u32::MAX);
                ch.consumed_acked = ch.consumed_acked.saturating_add(u64::from(n));
                ch.local_window = ch.local_window.saturating_add(u64::from(n));
                let mut w = Writer::message(msg::CHANNEL_WINDOW_ADJUST);
                w.u32(ch.peer).u32(n);
                messages.push(w.into_vec());
            }
        }
        for m in messages {
            self.send(m)?;
        }
        Ok(())
    }

    /// A backend future resolved (or was aborted).
    pub(crate) fn backend_finished(&mut self, tag: ChannelTag, status: Option<ExitStatus>) -> Flow {
        let raced = Duration::from_millis(self.persona.connection.session.output_at_end_ms);
        // Output written just before returning may still be queued.
        while let Ok(o) = self.out_rx_try_recv() {
            self.queue_output(o)?;
        }
        let broken_pipe = self
            .persona
            .connection
            .session
            .close_while_running
            .as_ref()
            .and_then(|w| w.broken_pipe_signal.clone());
        let Some(ch) = self.channel_of(tag) else {
            return Ok(());
        };
        let mut status = status.unwrap_or(ExitStatus::None);
        if status == ExitStatus::None
            && let Some(said) = &ch.early_exit
        {
            status = said.clone();
        }
        let broke = |name| ExitStatus::Signal {
            name,
            core_dumped: false,
            message: String::new(),
        };
        if ch.stdout_broken
            && !ch.close_received
            && let Some(name) = broken_pipe.clone()
        {
            // It wrote what nobody takes before it returned.
            status = broke(name);
        }
        if ch.close_received && !ch.close_sent {
            // The client closed while the program ran.
            let broken = ch.program.as_ref().is_some_and(Program::broken);
            if broken && let Some(name) = broken_pipe {
                status = broke(name);
            }
            ch.close_sent = true;
            let peer = ch.peer;
            let untold = match ch.exit_sent {
                true => ExitStatus::None,
                false => status.clone(),
            };
            self.send_end(peer, &untold)?;
            self.channels.remove(&tag.number);
            self.emit(SshEvent::SessionEnded {
                channel: tag.number,
                status,
            });
            return Ok(());
        }
        ch.output_at_end = ch.last_output.is_some_and(|t| t.elapsed() <= raced);
        ch.exit = Some(status);
        self.try_finish(tag.number)
    }

    /// The order of the messages ending a session: drawn by weight among the persona's
    /// matching `close_orders`, else `close_sequence_pty` / `close_sequence`.
    fn close_sequence(
        &self,
        pty: bool,
        subsystem: bool,
        client_eof: bool,
        eof_after: Option<Duration>,
        output_at_end: bool,
    ) -> Vec<CloseStep> {
        let s = &self.persona.connection.session;
        let candidates: Vec<&crate::persona::CloseOrder> = s
            .close_orders
            .iter()
            .filter(|o| {
                o.weight > 0
                    && o.pty.is_none_or(|p| p == pty)
                    && o.subsystem.is_none_or(|s| s == subsystem)
                    && o.client_eof.is_none_or(|e| e == client_eof)
                    && o.output_at_end.is_none_or(|e| e == output_at_end)
                    && o.client_eof_within_ms.is_none_or(|ms| {
                        client_eof && eof_after.is_none_or(|d| d <= Duration::from_millis(ms))
                    })
            })
            .collect();
        let total: u64 = candidates.iter().map(|o| u64::from(o.weight)).sum();
        if total > 0 {
            let mut draw = crate::rng::uniform(self.env.as_ref(), 0, total.saturating_sub(1));
            for o in &candidates {
                let w = u64::from(o.weight);
                if draw < w {
                    return o.sequence.clone();
                }
                draw = draw.saturating_sub(w);
            }
        }
        match (&s.close_sequence_pty, pty) {
            (Some(p), true) => p.clone(),
            _ => s.close_sequence.clone(),
        }
    }

    /// Runs the persona's close sequence once all output has been sent.
    fn try_finish(&mut self, id: u32) -> Flow {
        let session = &self.persona.connection.session;
        let eow_allowed = session.eow_client_software.is_empty()
            || session
                .eow_client_software
                .iter()
                .any(|p| wildcard_match(p, &self.client_software));
        let has_pty = self.channels.get(&id).is_some_and(|c| c.pty.is_some());
        let is_relay = self
            .channels
            .get(&id)
            .is_some_and(|c| matches!(c.kind, ChannelKind::Relay { .. }));
        let client_eof = self.channels.get(&id).is_some_and(|c| c.client_eof);
        let subsystem = self.channels.get(&id).is_some_and(|c| c.subsystem);
        let eof_after = self.channels.get(&id).and_then(|c| c.client_eof_after);
        let output_at_end = self.channels.get(&id).is_some_and(|c| c.output_at_end);
        let ahead = session.exit_status_before_held_output && !is_relay;
        // A window used up to the last byte holds EOF and CLOSE back as output does.
        let closed_window = session.eof_waits_for_window;
        // A relay is closed once the client has nothing more to say to it either.
        let half_closed = is_relay
            && self.persona.connection.relay_close_waits_for_client
            && self
                .channels
                .get(&id)
                .is_some_and(|c| !c.client_eof && !c.unwanted);
        // Whether output still waits for the client, and whether there is anything to say
        // about an end before it has gone.
        let ready = self
            .channels
            .get(&id)
            // A relay's far end says when it has nothing more to send; the relay itself
            // returns once the client's direction has ended too.
            .filter(|c| !c.finished && (c.exit.is_some() || (is_relay && c.far_ended)))
            .map(|c| {
                let held = !c.pending.is_empty()
                    || (closed_window && c.remote_window == 0 && !c.stdout_refused);
                (held, c.reported, c.sequence.clone())
            });
        let Some((held, reported, drawn)) = ready else {
            return Ok(());
        };
        if held && (!ahead || reported) {
            return Ok(());
        }
        let sequence = match drawn {
            Some(sequence) => sequence,
            None if is_relay => vec![CloseStep::Eof, CloseStep::Close],
            None => self.close_sequence(has_pty, subsystem, client_eof, eof_after, output_at_end),
        };
        let Some(ch) = self.channels.get_mut(&id) else {
            return Ok(());
        };
        let status = match ch.exit.clone() {
            Some(status) => status,
            None if is_relay => ExitStatus::None,
            None => return Ok(()),
        };
        // A relay that has only said EOF still takes what the client sends.
        if !half_closed {
            ch.stdin = None;
        }
        ch.signals = None;
        if held {
            ch.reported = true;
            ch.sequence = Some(sequence.clone());
        } else {
            ch.finished = !half_closed;
        }
        let peer = ch.peer;
        let mut messages = Vec::new();
        for step in sequence {
            match step {
                CloseStep::ExitStatus if !reported && !ch.exit_sent => {
                    messages.extend(exit_message(peer, &status));
                }
                // EOF and CLOSE follow the output still held.
                CloseStep::Eof | CloseStep::Close if held => {}
                CloseStep::Close if half_closed => {}
                CloseStep::Eof if !ch.eof_sent && !ch.stdout_refused => {
                    ch.eof_sent = true;
                    let mut w = Writer::message(msg::CHANNEL_EOF);
                    w.u32(peer);
                    messages.push(w.into_vec());
                }
                CloseStep::Close if !ch.close_sent => {
                    ch.close_sent = true;
                    let mut w = Writer::message(msg::CHANNEL_CLOSE);
                    w.u32(peer);
                    messages.push(w.into_vec());
                }
                CloseStep::Eow if !reported && !ch.client_eof && eow_allowed => {
                    let mut w = Writer::message(msg::CHANNEL_REQUEST);
                    w.u32(peer).str("eow@openssh.com").bool(false);
                    messages.push(w.into_vec());
                }
                _ => {}
            }
        }
        let remove = ch.close_sent && ch.close_received;
        if remove {
            self.channels.remove(&id);
        }
        if !is_relay && !reported {
            self.emit(SshEvent::SessionEnded {
                channel: id,
                status,
            });
        }
        for m in messages {
            self.send(m)?;
        }
        Ok(())
    }
}

/// Sends the end a program said before it returned, once.
fn say_exit(ch: &mut Channel, messages: &mut Vec<Vec<u8>>) {
    if !ch.exit_sent
        && let Some(status) = &ch.early_exit
    {
        ch.exit_sent = true;
        messages.extend(exit_message(ch.peer, status));
    }
}

/// `exit-status` or `exit-signal` for a session's end.
fn exit_message(peer: u32, status: &ExitStatus) -> Option<Vec<u8>> {
    let mut w = Writer::message(msg::CHANNEL_REQUEST);
    match status {
        ExitStatus::Code { code } => {
            w.u32(peer).str("exit-status").bool(false).u32(*code);
        }
        ExitStatus::Signal {
            name,
            core_dumped,
            message,
        } => {
            w.u32(peer)
                .str("exit-signal")
                .bool(false)
                .str(name)
                .bool(*core_dumped)
                .str(message)
                .str("");
        }
        ExitStatus::None => return None,
    }
    Some(w.into_vec())
}

/// RFC 4254 §8: opcodes 1 to 159 take a uint32; TTY_OP_END or a higher opcode ends the list.
fn modes_readable(mut modes: &[u8]) -> bool {
    while let Some((&opcode, rest)) = modes.split_first() {
        if opcode == 0 || opcode >= 160 {
            return true;
        }
        let Some((_, rest)) = rest.split_first_chunk::<4>() else {
            return false;
        };
        modes = rest;
    }
    true
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU32;

    use bytes::Bytes;
    use rsh_base::{BoxFuture, ConnInfo};

    use super::*;
    use crate::files::{FileAttributes, mode};

    struct Dropped(Arc<AtomicU32>);

    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// A file system with no sockets of its own: `/`, `/home/u` (the account's, uid 7),
    /// `/tmp` (anyone's), `/etc` (root's) and the file `/tmp/taken`.
    struct Plain;

    impl SshFileSystem for Plain {
        fn home<'a>(&'a self, _: &'a crate::files::FileContext) -> BoxFuture<'a, String> {
            Box::pin(async { "/home/u".to_owned() })
        }

        fn stat<'a>(
            &'a self,
            _: &'a crate::files::FileContext,
            path: &'a str,
            _: bool,
        ) -> BoxFuture<'a, Result<FileAttributes, FsError>> {
            let found = match path {
                "/" | "/etc" => Some((mode::S_IFDIR | 0o755, 0)),
                "/home/u" => Some((mode::S_IFDIR | 0o700, 7)),
                "/tmp" => Some((mode::S_IFDIR | 0o1777, 0)),
                "/tmp/taken" => Some((mode::S_IFREG | 0o644, 0)),
                _ => None,
            };
            Box::pin(async move {
                let (permissions, uid) = found.ok_or(FsError::NotFound)?;
                Ok(FileAttributes {
                    permissions: Some(permissions),
                    uid: Some(uid),
                    ..FileAttributes::default()
                })
            })
        }

        fn read_dir<'a>(
            &'a self,
            _: &'a crate::files::FileContext,
            _: &'a str,
        ) -> BoxFuture<'a, Result<Vec<crate::files::DirEntry>, FsError>> {
            Box::pin(async { Err(FsError::Unsupported) })
        }

        fn read<'a>(
            &'a self,
            _: &'a crate::files::FileContext,
            _: &'a str,
            _: u64,
            _: u32,
        ) -> BoxFuture<'a, Result<Bytes, FsError>> {
            Box::pin(async { Err(FsError::Unsupported) })
        }
    }

    /// Without `bind_socket`, what `bind` would say is told from the directory's attributes.
    #[tokio::test]
    async fn a_socket_path_is_judged_by_its_directory() {
        let ctx = crate::files::FileContext {
            conn: ConnInfo::for_test(),
            username: "u".to_owned(),
            principal: "u".to_owned(),
            channel: 0,
            protocol: FileProtocol::Sftp,
        };
        for (path, free) in [
            ("/tmp/sock", true),
            ("/home/u/sock", true),
            ("/tmp/taken", false),
            ("/tmp", false),
            ("/etc/sock", false),
            ("/sock", false),
            ("/nowhere/sock", false),
            ("/tmp/taken/sock", false),
        ] {
            assert_eq!(could_bind(&Plain, &ctx, path).await, free, "{path}");
        }
    }

    /// Winding a program down ends, whatever the program does: one that waits for something
    /// is dropped after the time it is given, one that never stops asking for another poll
    /// after [`MAX_CLOSING_POLLS`] of them.
    #[tokio::test(start_paused = true)]
    async fn a_program_that_does_not_return_is_dropped() {
        let dropped = Arc::new(AtomicU32::new(0));
        let guard = Dropped(Arc::clone(&dropped));
        let waits = Box::pin(async move {
            let _guard = guard;
            std::future::pending::<ExitStatus>().await
        });
        let (program, running) = Program::new(waits, Closing::default(), true);
        let before = tokio::time::Instant::now();
        program.wind_down(Duration::from_millis(50)).await;
        assert_eq!(before.elapsed(), Duration::from_millis(50));
        assert_eq!(dropped.load(Ordering::Relaxed), 1);
        assert_eq!(running.await, None);

        let polls = Arc::new(AtomicU32::new(0));
        let (seen, guard) = (Arc::clone(&polls), Dropped(Arc::clone(&dropped)));
        let spins = Box::pin(async move {
            let _guard = guard;
            std::future::poll_fn(|cx| {
                seen.fetch_add(1, Ordering::Relaxed);
                cx.waker().wake_by_ref();
                Poll::<ExitStatus>::Pending
            })
            .await
        });
        let (program, _running) = Program::new(spins, Closing::default(), true);
        program.wind_down(Duration::from_secs(3600)).await;
        assert_eq!(polls.load(Ordering::Relaxed), MAX_CLOSING_POLLS);
        assert_eq!(dropped.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn output_waiting_for_the_window_is_joined() {
        let mut pending = VecDeque::new();
        for _ in 0..100_000 {
            append_pending(&mut pending, false, b"x");
        }
        append_pending(&mut pending, true, b"e");
        append_pending(&mut pending, false, b"o");
        assert!(
            pending.len() <= 100_000 / PENDING_CHUNK + 3,
            "{}",
            pending.len()
        );
        let bytes: usize = pending.iter().map(|(_, b)| b.len()).sum();
        assert_eq!(bytes, 100_002);
        let order: Vec<bool> = pending.iter().map(|(e, _)| *e).collect();
        assert_eq!(order.get(order.len() - 2..), Some(&[true, false][..]));
    }
}
