//! Relaying HTTP requests to a twin.
//!
//! Requests go to the twin's `http` endpoint (an address from the twin lease, never from
//! the request) on one connection per client session, which the session recorder wraps so
//! both sides of the exchange are recorded. The connection is kept between requests, as the
//! client keeps its own, and re-opened only after an error or a close-delimited answer.
//! Before the first relayed request, the session's earlier requests are replayed (bounded)
//! so the twin reaches the same state; their answers are recorded and discarded.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_recorder::{Initiator, Layer, RecordingIo, StreamSpec};
use rsh_twin::{NullObserver, NullTap, RelayContext, RelayEnd, exchange};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use super::plan::{Http1Boundary, TwinAnswer};
use crate::services::SessionCtx;
use crate::twin::{TwinManager, TwinSlot};

/// Name of the twin service endpoint that serves HTTP.
pub const TWIN_SERVICE: &str = "http";

/// The recorded connection to a twin.
type TwinConn = RecordingIo<TcpStream>;

/// A twin attached to a session.
pub struct Attached {
    /// The slot (lease); dropping it ends the twin session.
    pub slot: TwinSlot,
    /// Pool name.
    pub pool: String,
    /// When it was attached (monotonic).
    pub since: Duration,
    /// The open connection to the twin, between exchanges.
    conn: Arc<Mutex<Option<TwinConn>>>,
}

impl Attached {
    /// A newly attached twin (no connection yet).
    pub fn new(slot: TwinSlot, pool: String, since: Duration) -> Self {
        Self {
            slot,
            pool,
            since,
            conn: Arc::new(Mutex::new(None)),
        }
    }
}

/// A connection lent to one `exchange`: shutting it down does nothing and dropping it hands
/// it back, so the next request reuses it.
struct Lent {
    io: Option<TwinConn>,
    home: Arc<Mutex<Option<TwinConn>>>,
}

impl Drop for Lent {
    fn drop(&mut self) {
        if let Some(io) = self.io.take() {
            *self.home.lock() = Some(io);
        }
    }
}

fn gone() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::NotConnected, "twin connection gone")
}

impl AsyncRead for Lent {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.io.as_mut() {
            Some(io) => Pin::new(io).poll_read(cx, buf),
            None => Poll::Ready(Err(gone())),
        }
    }
}

impl AsyncWrite for Lent {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.io.as_mut() {
            Some(io) => Pin::new(io).poll_write(cx, buf),
            None => Poll::Ready(Err(gone())),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.io.as_mut() {
            Some(io) => Pin::new(io).poll_flush(cx),
            None => Poll::Ready(Err(gone())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl std::fmt::Debug for Attached {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Attached")
            .field("slot", &self.slot)
            .field("pool", &self.pool)
            .finish()
    }
}

/// Bounded history of a session's requests, for replay.
#[derive(Debug, Default)]
pub struct History {
    requests: VecDeque<Bytes>,
    bytes: usize,
    /// Requests that did not fit.
    pub dropped: u64,
}

impl History {
    /// Remembers `request`, dropping the oldest to stay within `max_requests` and
    /// `max_bytes`.
    pub fn push(&mut self, request: Bytes, max_requests: usize, max_bytes: usize) {
        if request.len() > max_bytes || max_requests == 0 {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        self.bytes = self.bytes.saturating_add(request.len());
        self.requests.push_back(request);
        while self.requests.len() > max_requests || self.bytes > max_bytes {
            match self.requests.pop_front() {
                Some(r) => {
                    self.bytes = self.bytes.saturating_sub(r.len());
                    self.dropped = self.dropped.saturating_add(1);
                }
                None => break,
            }
        }
    }

    /// The remembered requests, oldest first.
    pub fn requests(&self) -> impl Iterator<Item = &Bytes> {
        self.requests.iter()
    }

    /// Number of remembered requests.
    pub fn len(&self) -> usize {
        self.requests.len()
    }

    /// Whether nothing is remembered.
    pub fn is_empty(&self) -> bool {
        self.requests.is_empty()
    }
}

/// Sends one request to the twin and reads its answer with rsh-http's response parser
/// ([`TwinAnswer`]): the client gets the twin's bytes up to the end of its response, and the
/// twin connection is kept only after a cleanly framed answer. Fails when the gate is
/// closed, the recorder must stop, the lease is revoked or the exchange fails.
pub async fn relay(
    attached: &Attached,
    manager: &Arc<TwinManager>,
    ctx: &SessionCtx,
    request: &[u8],
    head_request: bool,
) -> Result<TwinAnswer, String> {
    if !manager.gate().is_open() {
        return Err(format!(
            "twin gate closed: {}",
            manager.gate().reason().unwrap_or_default()
        ));
    }
    if ctx.recorder.must_stop() {
        manager
            .gate()
            .recorder_failed("session recorder failed closed");
        return Err("session recording failed".into());
    }
    let lease = &attached.slot.lease;
    if lease.is_revoked() {
        return Err("twin lease revoked".into());
    }
    let addr = lease
        .endpoint(TWIN_SERVICE)
        .ok_or_else(|| format!("twin has no {TWIN_SERVICE} endpoint"))?;
    let limits = manager.exchange_limits();
    let reuse = !limits.half_close_after_request;
    let existing = if reuse {
        attached.conn.lock().take()
    } else {
        None
    };
    let io = match existing {
        Some(io) => io,
        None => {
            let stream = tokio::time::timeout(
                Duration::from_millis(limits.connect_timeout_ms),
                TcpStream::connect(addr),
            )
            .await
            .map_err(|_| "connecting to the twin timed out".to_owned())?
            .map_err(|e| format!("connecting to the twin failed: {e}"))?;
            let mut conn = ctx.conn.clone();
            conn.peer = addr;
            ctx.recorder.wrap(
                stream,
                StreamSpec {
                    conn,
                    layer: Layer::Wire,
                    parent: None,
                    initiator: Initiator::Decoy,
                    label: Some("twin".into()),
                },
            )
        }
    };
    let rctx = RelayContext::for_lease(
        lease,
        TWIN_SERVICE,
        manager.env().clone(),
        Arc::new(NullTap),
        Arc::new(NullObserver),
    );
    let boundary = Http1Boundary { head_request };
    let lent = Lent {
        io: Some(io),
        home: attached.conn.clone(),
    };
    let result = exchange(lent, request, &rctx, limits, Some(&boundary)).await;
    let answer = result.as_ref().ok().map(|o| {
        // The boundary ended the read: the response is framed; otherwise the twin closed,
        // went quiet or hit a limit, and a close-delimited body ends there.
        let at_eof = o.summary.end != RelayEnd::Complete;
        TwinAnswer::read(o.response.clone(), head_request, at_eof)
    });
    // Only a cleanly framed answer leaves the connection reusable.
    let reusable = reuse && answer.as_ref().is_some_and(|a| a.reusable);
    if !reusable {
        drop(attached.conn.lock().take());
    }
    result.map_err(|e| e.to_string())?;
    lease.touch();
    answer.ok_or_else(|| "twin exchange failed".to_owned())
}

/// Replays the session's earlier requests to a newly attached twin. Answers are recorded
/// (the relay connection is wrapped) and discarded.
pub async fn replay(
    attached: &Attached,
    manager: &Arc<TwinManager>,
    ctx: &SessionCtx,
    history: &History,
) -> Result<usize, String> {
    let mut n = 0usize;
    for request in history.requests() {
        let head = request
            .get(..5)
            .is_some_and(|m| m.eq_ignore_ascii_case(b"HEAD "));
        relay(attached, manager, ctx, request, head).await?;
        n = n.saturating_add(1);
    }
    let _ = ctx.recorder.note(
        "twin_replay",
        None,
        &serde_json::json!({ "replayed": n, "dropped": history.dropped }),
    );
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_is_bounded() {
        let mut h = History::default();
        for i in 0..10u8 {
            h.push(Bytes::from(vec![i; 10]), 4, 35);
        }
        assert_eq!(h.len(), 3);
        assert!(h.dropped >= 7);
        h.push(Bytes::from(vec![0; 100]), 4, 35);
        assert_eq!(h.len(), 3);
    }
}
