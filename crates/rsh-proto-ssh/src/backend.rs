//! The post-authentication interface: what the caller plugs in behind a session channel.
//!
//! This crate never executes anything. When an authenticated client asks for a shell, a
//! command or a subsystem, the engine calls [`SessionBackend::start`] with a
//! [`SessionRequest`] and a [`SessionIo`]; the backend (a CLI emulator, or a relay to a
//! sandboxed VM) returns a future that runs the session and resolves to its
//! [`ExitStatus`]. The future is polled inside `serve_connection` (nothing is spawned) and
//! dropped if the client closes the channel or the connection.

use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use bytes::Bytes;
use rsh_base::{BoxFuture, ConnInfo};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::PollSender;

use crate::pipe;

/// What the client asked a session channel to run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SessionKind {
    /// An interactive shell.
    Shell,
    /// One command.
    Exec {
        /// The command as sent (may not be UTF-8).
        command: Vec<u8>,
    },
    /// A subsystem such as `sftp`.
    Subsystem {
        /// Subsystem name (lossy).
        name: String,
    },
}

/// `pty-req` parameters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtyRequest {
    /// TERM value.
    pub term: String,
    /// Columns.
    pub cols: u32,
    /// Rows.
    pub rows: u32,
    /// Width in pixels.
    pub width_px: u32,
    /// Height in pixels.
    pub height_px: u32,
    /// Encoded terminal modes, raw.
    pub modes: Vec<u8>,
}

/// Everything the backend needs to know about the session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRequest {
    /// The connection.
    pub conn: ConnInfo,
    /// Principal chosen by the authentication policy.
    pub principal: String,
    /// User name the client authenticated as.
    pub username: String,
    /// Our channel number.
    pub channel: u32,
    /// Shell, exec or subsystem.
    pub kind: SessionKind,
    /// Terminal, if one was requested.
    pub pty: Option<PtyRequest>,
    /// Environment variables the persona accepted, in order.
    pub env: Vec<(String, String)>,
}

/// Out-of-band events for a running session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SessionSignal {
    /// Terminal size changed.
    WindowChange {
        /// Columns.
        cols: u32,
        /// Rows.
        rows: u32,
        /// Width in pixels.
        width_px: u32,
        /// Height in pixels.
        height_px: u32,
    },
    /// A signal by name (`INT`, `TERM`…).
    Signal {
        /// Name without `SIG`.
        name: String,
    },
    /// A break of this length in milliseconds.
    Break {
        /// Length.
        millis: u32,
    },
}

/// How a session ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExitStatus {
    /// `exit-status` with this code.
    Code {
        /// Exit code.
        code: u32,
    },
    /// `exit-signal`.
    Signal {
        /// Signal name without `SIG`.
        name: String,
        /// Whether a core was dumped.
        core_dumped: bool,
        /// Error message.
        message: String,
    },
    /// No exit status is sent.
    None,
}

/// Why a backend refused to start a session (the client gets CHANNEL_FAILURE).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackendRefusal(pub String);

/// The caller's post-authentication implementation.
pub trait SessionBackend: Send + Sync + 'static {
    /// Called when an authenticated client asks a session channel for a shell, a command or
    /// a subsystem (the engine's own SFTP and SCP included), before
    /// [`SessionBackend::start`] and before the request is answered. For a backend that has
    /// something to set up first, such as a machine to hand the session to.
    ///
    /// `None` (the default): go on. Otherwise the engine sends what it has queued and waits
    /// for the future, handling nothing else of the connection meanwhile, so the future must
    /// bound its own time; when it resolves to `false` the request is refused. `request.pty`
    /// and `request.env` are those of the channel so far; a forced command has not been
    /// applied to `request.kind`.
    fn admit(&self, request: &SessionRequest) -> Option<BoxFuture<'static, bool>> {
        let _ = request;
        None
    }

    /// Starts a session, or refuses it. The returned future runs the session; it must not
    /// block the thread. It is dropped if the client goes away.
    fn start(
        &self,
        request: SessionRequest,
        io: SessionIo,
    ) -> Result<BoxFuture<'static, ExitStatus>, BackendRefusal>;
}

/// A backend that refuses every session.
#[derive(Clone, Copy, Debug, Default)]
pub struct RefuseAll;

impl SessionBackend for RefuseAll {
    fn start(
        &self,
        _request: SessionRequest,
        _io: SessionIo,
    ) -> Result<BoxFuture<'static, ExitStatus>, BackendRefusal> {
        Err(BackendRefusal("no backend".into()))
    }
}

/// Byte streams and signals of one session.
pub struct SessionIo {
    /// What the client typed or sent.
    pub stdin: ChannelReader,
    /// Session standard output.
    pub stdout: ChannelWriter,
    /// Session standard error (extended data type 1).
    pub stderr: ChannelWriter,
    /// Window changes, signals, breaks.
    pub signals: mpsc::Receiver<SessionSignal>,
    /// The connection's budget for upload content held in memory: a backend that keeps what
    /// the client pipes into a shell takes a [`crate::UploadReservation`] for it.
    pub uploads: crate::UploadBudget,
}

impl std::fmt::Debug for SessionIo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionIo").finish_non_exhaustive()
    }
}

/// The channel that what a program sends back belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChannelTag {
    /// Its number, which a later channel may be given again.
    pub number: u32,
    /// Which channel of the connection it is: no two have the same.
    pub serial: u32,
}

/// Output of a backend towards the engine.
#[derive(Debug)]
pub(crate) struct Output {
    pub channel: ChannelTag,
    pub stderr: bool,
    pub data: Bytes,
    /// Instead of data: what became of one direction of a relayed stream.
    pub far_end: Option<FarEnd>,
}

/// What a relay, or a program carried from elsewhere, tells the engine about its far end, in
/// the order of the data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FarEnd {
    /// It will send nothing more.
    Ended,
    /// It takes nothing more: a write to it failed.
    Refuses,
    /// A session's program ended this way, while its channel goes on.
    Exited(ExitStatus),
}

/// Shared consumption counter used for flow control.
#[derive(Debug, Default)]
pub(crate) struct Consumed {
    pub bytes: AtomicU64,
    /// Those of them the program read itself.
    pub read: AtomicU64,
}

/// Reader side of a session's stdin. Reading returns `Ok(0)` once the client sent EOF.
pub struct ChannelReader {
    rx: pipe::Receiver,
    consumed: Arc<Consumed>,
    notify: Arc<Notify>,
}

impl std::fmt::Debug for ChannelReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelReader").finish_non_exhaustive()
    }
}

impl ChannelReader {
    pub(crate) fn new(rx: pipe::Receiver, consumed: Arc<Consumed>, notify: Arc<Notify>) -> Self {
        Self {
            rx,
            consumed,
            notify,
        }
    }
}

impl AsyncRead for ChannelReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let n = std::task::ready!(self.rx.poll_read(cx, buf));
        if n > 0 {
            let n = u64::try_from(n).unwrap_or(0);
            self.consumed.read.fetch_add(n, Ordering::Relaxed);
            self.consumed.bytes.fetch_add(n, Ordering::Relaxed);
            self.notify.notify_one();
        }
        Poll::Ready(Ok(()))
    }
}

/// What a program that outlives its channel may still write before its writes fail.
const CLOSING_OUTPUT: usize = 4 << 20;
/// Writes thrown away between two turns given to the rest of the connection.
const CLOSING_WRITES_PER_TURN: usize = 16;
/// Writes that fail before a program that keeps writing is left waiting.
const CLOSING_FAILURES: usize = 64;

/// Set once the client is done with a channel whose program is still running: the program
/// takes what was queued for it, and what it writes is thrown away.
#[derive(Clone, Debug, Default)]
pub(crate) struct Closing(Arc<ClosingState>);

#[derive(Debug, Default)]
struct ClosingState {
    set: AtomicBool,
    bytes: AtomicUsize,
    writes: AtomicUsize,
    failures: AtomicUsize,
    /// Told of the first write thrown away.
    watcher: OnceLock<Arc<Notify>>,
}

impl Closing {
    pub(crate) fn set(&self) {
        self.0.set.store(true, Ordering::Relaxed);
    }

    pub(crate) fn is_set(&self) -> bool {
        self.0.set.load(Ordering::Relaxed)
    }

    /// [`Closing::set`], with `watcher` told of the first write thrown away.
    pub(crate) fn set_watched(&self, watcher: Arc<Notify>) {
        let _ = self.0.watcher.set(watcher);
        self.set();
    }

    /// Whether anything was written after [`Closing::set`].
    pub(crate) fn written(&self) -> bool {
        self.0.writes.load(Ordering::Relaxed) > 0
    }

    /// Counts a write that is thrown away; how many came before it.
    fn count(&self) -> usize {
        let before = self.0.writes.fetch_add(1, Ordering::Relaxed);
        if before == 0
            && let Some(watcher) = self.0.watcher.get()
        {
            watcher.notify_one();
        }
        before
    }

    /// Takes a write of `len` bytes and throws it away.
    fn discard(&self, cx: &mut Context<'_>, len: usize) -> Poll<std::io::Result<usize>> {
        let state = &self.0;
        if state.bytes.load(Ordering::Relaxed) >= CLOSING_OUTPUT {
            return if state.failures.fetch_add(1, Ordering::Relaxed) < CLOSING_FAILURES {
                Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
            } else {
                Poll::Pending
            };
        }
        let writes = self.count();
        if writes % CLOSING_WRITES_PER_TURN == CLOSING_WRITES_PER_TURN - 1 {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        state.bytes.fetch_add(len, Ordering::Relaxed);
        Poll::Ready(Ok(len))
    }
}

/// Writer side of a session's stdout or stderr.
pub struct ChannelWriter {
    tx: PollSender<Output>,
    channel: ChannelTag,
    stderr: bool,
    closing: Closing,
}

impl std::fmt::Debug for ChannelWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelWriter")
            .field("channel", &self.channel.number)
            .field("stderr", &self.stderr)
            .finish()
    }
}

/// Largest chunk a single write hands to the engine.
const WRITE_CHUNK: usize = 16_384;

impl ChannelWriter {
    pub(crate) fn new(
        tx: mpsc::Sender<Output>,
        channel: ChannelTag,
        stderr: bool,
        closing: Closing,
    ) -> Self {
        Self {
            tx: PollSender::new(tx),
            channel,
            stderr,
            closing,
        }
    }

    /// Whether the client is done with the channel: nothing written reaches it.
    pub(crate) fn is_closing(&self) -> bool {
        self.closing.is_set()
    }

    pub(crate) fn closing(&self) -> Closing {
        self.closing.clone()
    }

    /// Tells the engine about a relay's far end, after what has been written so far. Says
    /// nothing once the client is done with the channel.
    pub(crate) async fn mark(&mut self, far_end: FarEnd) {
        if self.closing.is_set()
            || std::future::poll_fn(|cx| self.tx.poll_reserve(cx))
                .await
                .is_err()
        {
            return;
        }
        let item = Output {
            channel: self.channel,
            stderr: false,
            data: Bytes::new(),
            far_end: Some(far_end),
        };
        let _ = self.tx.send_item(item);
    }

    /// Says that the program has no more output: the client is sent CHANNEL_EOF, once, after
    /// what has been written so far, while the program may go on (a program that closes its
    /// standard output and error). One call, on either writer, speaks for both; what is
    /// written afterwards is dropped. A program that never calls it has its EOF sent with
    /// its exit status, as before.
    pub async fn eof(&mut self) {
        self.mark(FarEnd::Ended).await;
    }

    /// Says how the program ended, while the channel goes on: the client is sent
    /// `exit-status` or `exit-signal` once, after what has been written so far, and what the
    /// backend returns does not send it again. For a program that runs elsewhere and whose
    /// end is heard before its output's: the two reach the client in the order they were
    /// said here, this and [`eof`](Self::eof). Without this call the end is sent as the
    /// persona orders it, when the backend returns.
    pub async fn exit(&mut self, status: ExitStatus) {
        self.mark(FarEnd::Exited(status)).await;
    }

    /// Records, once the client is done with the channel, that there was something to
    /// write which was not written.
    pub(crate) fn note_discarded(&self) {
        if self.closing.is_set() {
            self.closing.count();
        }
    }
}

impl AsyncWrite for ChannelWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.closing.is_set() {
            return self.closing.discard(cx, buf.len().min(WRITE_CHUNK));
        }
        match self.tx.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {
                let n = buf.len().min(WRITE_CHUNK);
                let item = Output {
                    channel: self.channel,
                    stderr: self.stderr,
                    data: Bytes::copy_from_slice(buf.get(..n).unwrap_or(&[])),
                    far_end: None,
                };
                match self.tx.send_item(item) {
                    Ok(()) => Poll::Ready(Ok(n)),
                    Err(_) => Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into())),
                }
            }
            Poll::Ready(Err(_)) => Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into())),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.tx.close();
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use std::task::Waker;

    use super::*;

    /// A program still writing after its channel is gone is taken at its word up to a
    /// limit, gives other tasks turns, then gets a broken pipe and, if it goes on, waits.
    #[test]
    fn what_is_written_for_a_client_that_left_is_bounded() {
        let closing = Closing::default();
        closing.set();
        let mut cx = Context::from_waker(Waker::noop());
        let (mut taken, mut turns, mut broken, mut left_waiting) = (0usize, 0, 0, false);
        for _ in 0..10_000 {
            match closing.discard(&mut cx, WRITE_CHUNK) {
                Poll::Ready(Ok(n)) => taken += n,
                Poll::Ready(Err(_)) => broken += 1,
                Poll::Pending if broken == 0 => turns += 1,
                Poll::Pending => left_waiting = true,
            }
        }
        assert_eq!(taken, CLOSING_OUTPUT);
        assert!(turns >= CLOSING_OUTPUT / WRITE_CHUNK / CLOSING_WRITES_PER_TURN);
        assert_eq!(broken, CLOSING_FAILURES);
        assert!(left_waiting);
    }
}
