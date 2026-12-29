//! The clear text of one channel, in the recording: a stream of its own, a child of the
//! encrypted one, as the plaintext of a TLS upgrade is. What the client sent is its inbound
//! direction, what it was sent the outbound one, within the recorder's limits.

use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use rsh_base::ConnInfo;
use rsh_recorder::{Initiator, Layer, RecordingIo, SessionHandle, StreamId, StreamSpec};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Gives the recorder's reader what is to be recorded as inbound, and takes what it writes.
#[derive(Default)]
struct Feed {
    inbound: Vec<u8>,
    at: usize,
}

impl AsyncRead for Feed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let rest = self.inbound.get(self.at..).unwrap_or_default();
        let n = rest.len().min(buf.remaining());
        if let Some(head) = rest.get(..n) {
            buf.put_slice(head);
        }
        self.at = self.at.saturating_add(n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Feed {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// One channel's clear text.
pub(super) struct Tape {
    io: RecordingIo<Feed>,
}

impl std::fmt::Debug for Tape {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tape").finish_non_exhaustive()
    }
}

impl Tape {
    pub fn new(
        recorder: &SessionHandle,
        conn: ConnInfo,
        parent: Option<StreamId>,
        label: &str,
    ) -> Self {
        let spec = StreamSpec {
            conn,
            layer: Layer::Plaintext,
            parent,
            initiator: Initiator::Peer,
            label: Some(label.to_owned()),
        };
        Self {
            io: recorder.wrap(Feed::default(), spec),
        }
    }

    /// Bytes the client sent.
    pub fn inbound(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let feed = self.io.get_mut();
        feed.inbound.clear();
        feed.inbound.extend_from_slice(data);
        feed.at = 0;
        let mut cx = Context::from_waker(Waker::noop());
        let mut room = [0u8; 16 * 1024];
        while self.io.get_ref().at < data.len() {
            let mut buf = ReadBuf::new(&mut room);
            let read = Pin::new(&mut self.io).poll_read(&mut cx, &mut buf);
            if !matches!(read, Poll::Ready(Ok(()))) || buf.filled().is_empty() {
                break;
            }
        }
    }

    /// Bytes the client was sent.
    pub fn outbound(&mut self, data: &[u8]) {
        let mut cx = Context::from_waker(Waker::noop());
        let mut rest = data;
        while !rest.is_empty() {
            match Pin::new(&mut self.io).poll_write(&mut cx, rest) {
                Poll::Ready(Ok(n)) if n > 0 => rest = rest.get(n..).unwrap_or_default(),
                _ => break,
            }
        }
    }
}

impl Drop for Tape {
    /// Both directions end as closed ones, not as dropped.
    fn drop(&mut self) {
        let mut cx = Context::from_waker(Waker::noop());
        let feed = self.io.get_mut();
        feed.inbound.clear();
        feed.at = 0;
        let mut room = [0u8; 1];
        let mut buf = ReadBuf::new(&mut room);
        let _ = Pin::new(&mut self.io).poll_read(&mut cx, &mut buf);
        let _ = Pin::new(&mut self.io).poll_shutdown(&mut cx);
    }
}
