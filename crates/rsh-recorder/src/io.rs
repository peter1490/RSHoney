//! [`RecordingIo`]: a transparent wrapper around any [`rsh_base::Io`] that records every chunk
//! read or written, with timestamps, and the way the stream ended.
//!
//! Transparency: bytes, chunk boundaries, `Pending`, errors and shutdown are passed through
//! unchanged. Recording is a short critical section (a copy into a per-stream arena) taken
//! after the inner call returns, and it never waits: when a limit is reached, recording stops
//! (the truncation is recorded) and the stream carries on. The only way the wrapper changes
//! what the peer sees is the fail-closed policy, which makes reads and writes fail once the
//! session's recording has failed.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::BytesMut;
use parking_lot::Mutex;
use rsh_base::TlsSummary;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::inflate::{InflateFormat, InflateMark};
use crate::manifest::LimitKind;
use crate::session::SessionShared;
use crate::stamp::Stamp;
use crate::transcript::{Direction, StreamId, TerminationKind, Transcript, TranscriptItem};

/// Longest error description kept in a transcript.
const MAX_DETAIL: usize = 256;
/// Minimum growth of a stream's arena, to amortise allocations for small chunks.
const ARENA_STEP: usize = 16 * 1024;

pub(crate) struct StreamState {
    pub(crate) t: Transcript,
    arena: BytesMut,
    pending_gap: [u64; 2],
    truncated: bool,
    ended: bool,
    frozen: bool,
    /// Items before this index were written out by a spill (their payloads are released).
    spilled: usize,
    /// Where each direction turns compressed, if the caller said so.
    inflate: [Option<InflateMark>; 2],
}

/// The recording side of one stream, shared by its [`RecordingIo`] and [`StreamHandle`]s.
pub(crate) struct StreamTap {
    session: Arc<SessionShared>,
    id: StreamId,
    state: Mutex<StreamState>,
}

fn bounded_detail(s: String) -> String {
    if s.len() <= MAX_DETAIL {
        return s;
    }
    let mut end = MAX_DETAIL;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or("").to_owned()
}

impl StreamState {
    fn flush_gaps(&mut self) {
        for dir in [Direction::Inbound, Direction::Outbound] {
            let slot = &mut self.pending_gap[dir.index()];
            if *slot > 0 {
                let len = std::mem::take(slot);
                self.t.items.push(TranscriptItem::Gap { dir, len });
            }
        }
    }
}

impl StreamTap {
    pub(crate) fn new(session: Arc<SessionShared>, t: Transcript) -> Self {
        Self {
            session,
            id: t.id,
            state: Mutex::new(StreamState {
                t,
                arena: BytesMut::new(),
                pending_gap: [0, 0],
                truncated: false,
                ended: false,
                frozen: false,
                spilled: 0,
                inflate: [None, None],
            }),
        }
    }

    fn now(&self) -> Stamp {
        Stamp::now(self.session.env())
    }

    /// The stream's identifier.
    pub(crate) fn id(&self) -> StreamId {
        self.id
    }

    /// The compression marks of both directions (inbound, outbound).
    pub(crate) fn inflate_marks(&self) -> [Option<InflateMark>; 2] {
        self.state.lock().inflate
    }

    /// Marks `dir` as compressed from `offset` (bytes seen in that direction; `None`: from
    /// now). The first mark of a direction wins. Refused once frozen, or when the session's
    /// stream allowance for compression is used up.
    fn set_inflate(&self, dir: Direction, offset: Option<u64>, format: InflateFormat) -> bool {
        let first_for_stream = {
            let st = self.state.lock();
            if st.frozen {
                return false;
            }
            if st.inflate.get(dir.index()).is_none_or(Option::is_some) {
                return false;
            }
            st.inflate.iter().all(Option::is_none)
        };
        if first_for_stream && !self.session.admit_inflate_stream() {
            return false;
        }
        let mut st = self.state.lock();
        if st.frozen {
            return false;
        }
        let seen = match dir {
            Direction::Inbound => st.t.bytes_seen.inbound,
            Direction::Outbound => st.t.bytes_seen.outbound,
        };
        let offset = offset.unwrap_or(seen);
        match st.inflate.get_mut(dir.index()) {
            Some(slot @ None) => {
                *slot = Some(InflateMark { offset, format });
                true
            }
            _ => false,
        }
    }

    fn record_data(&self, dir: Direction, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let n = data.len() as u64;
        let mut hit: Option<(LimitKind, String)> = None;
        {
            let mut st = self.state.lock();
            if st.frozen {
                return;
            }
            st.t.bytes_seen.add(dir, n);
            if st.truncated || st.ended {
                let slot = &mut st.pending_gap[dir.index()];
                *slot = slot.saturating_add(n);
                return;
            }
            let cost = n.saturating_add(self.session.config().limits.chunk_overhead_bytes);
            match self.session.reserve(cost) {
                Ok(()) => {
                    let at = self.now();
                    if st.arena.capacity() < data.len() {
                        st.arena.reserve(data.len().max(ARENA_STEP));
                    }
                    st.arena.extend_from_slice(data);
                    let chunk = st.arena.split().freeze();
                    st.t.bytes_recorded.add(dir, n);
                    st.t.items.push(TranscriptItem::Data {
                        dir,
                        at,
                        data: chunk,
                    });
                }
                Err(kind) => {
                    let at = self.now();
                    let reason = match kind {
                        LimitKind::TotalBytes => "recorder-wide byte budget reached",
                        _ => "session byte cap reached",
                    };
                    st.truncated = true;
                    st.t.items.push(TranscriptItem::Truncated {
                        at,
                        reason: reason.to_owned(),
                    });
                    let slot = &mut st.pending_gap[dir.index()];
                    *slot = slot.saturating_add(n);
                    hit = Some((kind, format!("{reason}; recording of stream data stopped")));
                }
            }
        }
        if let Some((kind, detail)) = hit {
            self.session.limit_hit(kind, Some(self.id), detail);
        } else {
            self.session.maybe_spill();
        }
    }

    /// For a spill: the items recorded since the last spill and up to `cut` (monotonic), as a
    /// transcript of their own sharing the payloads, with the index the spill ends at. `None`
    /// once frozen or when nothing new was recorded.
    pub(crate) fn spill_peek(&self, cut: std::time::Duration) -> Option<(Transcript, usize)> {
        let st = self.state.lock();
        if st.frozen {
            return None;
        }
        let len = st.t.items.len();
        let start = st.spilled.min(len);
        let rest = st.t.items.get(start..).unwrap_or(&[]);
        let end = rest
            .iter()
            .position(|i| i.mono().is_some_and(|m| m > cut))
            .map_or(len, |p| start.saturating_add(p));
        if end <= start {
            return None;
        }
        let mut part = Transcript::new(st.t.id, st.t.spec.clone(), st.t.opened);
        part.tls = st.t.tls.clone();
        part.items = st.t.items.get(start..end).unwrap_or(&[]).to_vec();
        Some((part, end))
    }

    /// After a successful spill up to item `end`: drops the payloads of the spilled items (the
    /// items stay, so counters, gaps and ends remain exact) and returns the bytes released.
    pub(crate) fn spill_commit(&self, end: usize) -> u64 {
        let mut st = self.state.lock();
        let len = st.t.items.len();
        let start = st.spilled.min(len);
        let end = end.min(len);
        let mut freed = 0u64;
        for item in st.t.items.iter_mut().take(end).skip(start) {
            if let TranscriptItem::Data { data, .. } = item {
                freed = freed.saturating_add(data.len() as u64);
                *data = bytes::Bytes::new();
            }
        }
        st.spilled = st.spilled.max(end);
        freed
    }

    fn record_fin(&self, dir: Direction) {
        let mut st = self.state.lock();
        if st.frozen || st.ended || st.t.fin(dir).is_some() {
            return;
        }
        let at = self.now();
        st.flush_gaps();
        st.t.items.push(TranscriptItem::Fin { dir, at });
    }

    fn record_error(&self, dir: Direction, e: &io::Error) {
        let kind = match e.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => return,
            io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe => TerminationKind::PeerReset,
            io::ErrorKind::TimedOut => TerminationKind::Timeout,
            _ => TerminationKind::IoError,
        };
        let side = match dir {
            Direction::Inbound => "read",
            Direction::Outbound => "write",
        };
        self.mark_end(
            kind,
            Some(bounded_detail(format!("{side}: {:?}: {e}", e.kind()))),
        );
    }

    pub(crate) fn mark_end(&self, kind: TerminationKind, detail: Option<String>) {
        let mut st = self.state.lock();
        if st.frozen || st.ended {
            return;
        }
        let at = self.now();
        st.flush_gaps();
        st.t.items.push(TranscriptItem::End {
            at,
            kind,
            detail: detail.map(bounded_detail),
        });
        st.ended = true;
    }

    fn set_tls(&self, tls: TlsSummary) {
        let mut st = self.state.lock();
        if !st.frozen {
            st.t.tls = Some(tls);
        }
    }

    fn snapshot(&self) -> Transcript {
        let st = self.state.lock();
        let mut t = st.t.clone();
        for dir in [Direction::Inbound, Direction::Outbound] {
            let len = st.pending_gap[dir.index()];
            if len > 0 {
                t.items.push(TranscriptItem::Gap { dir, len });
            }
        }
        t
    }

    /// Stops recording and hands over the transcript, with the index of the first item not
    /// yet spilled. A stream still open gets an `OpenAtFinish` end.
    pub(crate) fn freeze_spilled(&self, at: Stamp) -> (Transcript, usize) {
        let mut st = self.state.lock();
        let spilled = st.spilled;
        if st.frozen {
            return (st.t.clone(), spilled);
        }
        st.flush_gaps();
        if !st.ended {
            st.t.items.push(TranscriptItem::End {
                at,
                kind: TerminationKind::OpenAtFinish,
                detail: None,
            });
            st.ended = true;
        }
        st.frozen = true;
        st.arena = BytesMut::new();
        // Hand the transcript over (memory is released when the session is written); a
        // snapshot taken later sees an empty stream.
        let empty = Transcript::new(self.id, st.t.spec.clone(), st.t.opened);
        (std::mem::replace(&mut st.t, empty), spilled)
    }

    fn fail_closed_error(&self) -> Option<io::Error> {
        if !self.session.fail_closed_tripped() {
            return None;
        }
        self.mark_end(
            TerminationKind::LocalAbort,
            Some("fail-closed: session recording failed".to_owned()),
        );
        Some(io::Error::other(
            "rsh-recorder: recording failed and the policy is fail-closed",
        ))
    }
}

/// A handle on a recorded stream: identity, explicit end marking, live snapshot.
#[derive(Clone)]
pub struct StreamHandle {
    tap: Arc<StreamTap>,
}

impl std::fmt::Debug for StreamHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamHandle")
            .field("id", &self.tap.id)
            .finish()
    }
}

impl StreamHandle {
    /// The stream's identifier within its session.
    pub fn id(&self) -> StreamId {
        self.tap.id
    }

    /// Records how the stream ended, when the I/O layer cannot see it (the caller's timeout
    /// fired, the engine decided to reset). The first end recorded wins.
    pub fn mark_end(&self, kind: TerminationKind, detail: Option<String>) {
        self.tap.mark_end(kind, detail);
    }

    /// Records the TLS parameters negotiated on this stream.
    pub fn set_tls(&self, tls: TlsSummary) {
        self.tap.set_tls(tls);
    }

    /// A copy of what has been recorded so far (pending gaps included).
    pub fn snapshot(&self) -> Transcript {
        self.tap.snapshot()
    }

    /// Says that `dir` of this stream is compressed (`format`) from byte `offset` of that
    /// direction (counting every byte that crossed, recorded or not; `None`: from the bytes
    /// seen so far, i.e. what crosses next). The stream is still recorded byte for byte; the
    /// session's captures then also carry `inflated.pcapng` with the decoded bytes, bounded
    /// by `RecorderConfig::inflate` (see [`crate::inflate`]). For IMAP `COMPRESS=DEFLATE`:
    /// mark the outbound direction right after writing the tagged `OK`, and the inbound one
    /// at the offset just past the `COMPRESS` command line. Returns whether the mark was
    /// taken: the first mark of a direction wins; marks are refused once the session is
    /// finishing or `inflate.max_streams` streams are marked.
    pub fn inflate_from(&self, dir: Direction, offset: Option<u64>, format: InflateFormat) -> bool {
        self.tap.set_inflate(dir, offset, format)
    }
}

/// Transparent recording wrapper. Created by [`crate::SessionHandle::wrap`].
pub struct RecordingIo<S> {
    inner: S,
    tap: Option<Arc<StreamTap>>,
}

impl<S> std::fmt::Debug for RecordingIo<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordingIo")
            .field("stream", &self.tap.as_ref().map(|t| t.id))
            .finish_non_exhaustive()
    }
}

impl<S> RecordingIo<S> {
    pub(crate) fn new(inner: S, tap: Option<Arc<StreamTap>>) -> Self {
        Self { inner, tap }
    }

    /// The stream's handle, or `None` when this stream is not recorded (stream limit reached or
    /// session already finished).
    pub fn handle(&self) -> Option<StreamHandle> {
        self.tap
            .as_ref()
            .map(|t| StreamHandle { tap: Arc::clone(t) })
    }

    /// The stream identifier, if recorded.
    pub fn stream_id(&self) -> Option<StreamId> {
        self.tap.as_ref().map(|t| t.id)
    }

    /// The wrapped stream.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// The wrapped stream, mutably. Bytes moved through it directly are not recorded.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    fn fail_closed(&self) -> Option<io::Error> {
        self.tap.as_ref().and_then(|t| t.fail_closed_error())
    }
}

impl<S> Drop for RecordingIo<S> {
    fn drop(&mut self) {
        if let Some(t) = &self.tap {
            t.mark_end(TerminationKind::Dropped, None);
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for RecordingIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(e) = this.fail_closed() {
            return Poll::Ready(Err(e));
        }
        let before = buf.filled().len();
        let asked = buf.remaining() > 0;
        let res = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Some(tap) = &this.tap {
            match &res {
                Poll::Ready(Ok(())) => {
                    let got = buf.filled().get(before..).unwrap_or(&[]);
                    if !got.is_empty() {
                        tap.record_data(Direction::Inbound, got);
                    } else if asked {
                        tap.record_fin(Direction::Inbound);
                    }
                }
                Poll::Ready(Err(e)) => tap.record_error(Direction::Inbound, e),
                Poll::Pending => {}
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RecordingIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(e) = this.fail_closed() {
            return Poll::Ready(Err(e));
        }
        let res = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Some(tap) = &this.tap {
            match &res {
                Poll::Ready(Ok(n)) => {
                    let sent = buf.get(..*n).unwrap_or(buf);
                    tap.record_data(Direction::Outbound, sent);
                }
                Poll::Ready(Err(e)) => tap.record_error(Direction::Outbound, e),
                Poll::Pending => {}
            }
        }
        res
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(e) = this.fail_closed() {
            return Poll::Ready(Err(e));
        }
        let res = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        if let Some(tap) = &this.tap {
            match &res {
                Poll::Ready(Ok(n)) => {
                    let mut left = *n;
                    for b in bufs {
                        if left == 0 {
                            break;
                        }
                        let take = left.min(b.len());
                        tap.record_data(Direction::Outbound, b.get(..take).unwrap_or(&[]));
                        left -= take;
                    }
                }
                Poll::Ready(Err(e)) => tap.record_error(Direction::Outbound, e),
                Poll::Pending => {}
            }
        }
        res
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(e) = this.fail_closed() {
            return Poll::Ready(Err(e));
        }
        let res = Pin::new(&mut this.inner).poll_flush(cx);
        if let (Some(tap), Poll::Ready(Err(e))) = (&this.tap, &res) {
            tap.record_error(Direction::Outbound, e);
        }
        res
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(e) = this.fail_closed() {
            return Poll::Ready(Err(e));
        }
        let res = Pin::new(&mut this.inner).poll_shutdown(cx);
        if let Some(tap) = &this.tap {
            match &res {
                Poll::Ready(Ok(())) => tap.record_fin(Direction::Outbound),
                Poll::Ready(Err(e)) => tap.record_error(Direction::Outbound, e),
                Poll::Pending => {}
            }
        }
        res
    }
}
