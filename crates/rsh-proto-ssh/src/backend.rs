//! The post-authentication interface: what the caller plugs in behind a session channel.
//!
//! This crate never executes anything. When an authenticated client asks for a shell, a
//! command or a subsystem, the engine calls [`SessionBackend::start`] with a
//! [`SessionRequest`] and a [`SessionIo`]; the backend (a CLI emulator, or a relay to a
//! sandboxed VM) returns a future that runs the session and resolves to its
//! [`ExitStatus`]. The future is polled inside `serve_connection` (nothing is spawned) and
//! dropped if the client closes the channel or the connection.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use rsh_base::{BoxFuture, ConnInfo};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::PollSender;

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
}

impl std::fmt::Debug for SessionIo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionIo").finish_non_exhaustive()
    }
}

/// Output of a backend towards the engine.
#[derive(Debug)]
pub(crate) struct Output {
    pub channel: u32,
    pub stderr: bool,
    pub data: Bytes,
}

/// Shared consumption counter used for flow control.
#[derive(Debug, Default)]
pub(crate) struct Consumed {
    pub bytes: AtomicU64,
}

/// Reader side of a session's stdin. Reading returns `Ok(0)` once the client sent EOF.
pub struct ChannelReader {
    rx: mpsc::UnboundedReceiver<Bytes>,
    current: Bytes,
    consumed: Arc<Consumed>,
    notify: Arc<Notify>,
}

impl std::fmt::Debug for ChannelReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelReader").finish_non_exhaustive()
    }
}

impl ChannelReader {
    pub(crate) fn new(
        rx: mpsc::UnboundedReceiver<Bytes>,
        consumed: Arc<Consumed>,
        notify: Arc<Notify>,
    ) -> Self {
        Self {
            rx,
            current: Bytes::new(),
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
        loop {
            if !self.current.is_empty() {
                let n = self.current.len().min(buf.remaining());
                let chunk = self.current.split_to(n);
                buf.put_slice(&chunk);
                self.consumed
                    .bytes
                    .fetch_add(u64::try_from(n).unwrap_or(0), Ordering::Relaxed);
                self.notify.notify_one();
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(b)) => self.current = b,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// Writer side of a session's stdout or stderr.
pub struct ChannelWriter {
    tx: PollSender<Output>,
    channel: u32,
    stderr: bool,
}

impl std::fmt::Debug for ChannelWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelWriter")
            .field("channel", &self.channel)
            .field("stderr", &self.stderr)
            .finish()
    }
}

/// Largest chunk a single write hands to the engine.
const WRITE_CHUNK: usize = 16_384;

impl ChannelWriter {
    pub(crate) fn new(tx: mpsc::Sender<Output>, channel: u32, stderr: bool) -> Self {
        Self {
            tx: PollSender::new(tx),
            channel,
            stderr,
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
        match self.tx.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {
                let n = buf.len().min(WRITE_CHUNK);
                let item = Output {
                    channel: self.channel,
                    stderr: self.stderr,
                    data: Bytes::copy_from_slice(buf.get(..n).unwrap_or(&[])),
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
