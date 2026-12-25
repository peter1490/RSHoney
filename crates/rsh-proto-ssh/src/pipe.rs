//! The queue between a channel's data and the session that reads it. It holds bytes, not
//! messages: what it takes up follows the bytes the client's window allows, however small
//! the messages they came in (a queue of messages costs some 64 bytes for each byte sent
//! alone).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use tokio::io::ReadBuf;

/// Capacity kept once the queue has been read empty.
const KEPT_CAPACITY: usize = 32 * 1024;

#[derive(Debug, Default)]
struct State {
    buf: VecDeque<u8>,
    reader: Option<Waker>,
    writer_gone: bool,
    reader_gone: bool,
}

type Shared = Arc<Mutex<State>>;

fn lock(shared: &Shared) -> MutexGuard<'_, State> {
    // Nothing here can panic with the state half changed.
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// An empty queue.
pub(crate) fn queue() -> (Sender, Receiver) {
    let shared = Shared::default();
    (Sender(Arc::clone(&shared)), Receiver(shared))
}

/// The engine's end. Dropping it is the end of the stream.
#[derive(Debug)]
pub(crate) struct Sender(Shared);

impl Sender {
    /// Queues `data`; `false` when nobody will ever read it.
    pub(crate) fn send(&self, data: &[u8]) -> bool {
        let waker = {
            let mut s = lock(&self.0);
            if s.reader_gone {
                return false;
            }
            if data.is_empty() {
                return true;
            }
            s.buf.extend(data);
            s.reader.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
        true
    }

    /// Bytes queued and not yet read.
    pub(crate) fn queued(&self) -> usize {
        lock(&self.0).buf.len()
    }

    /// Bytes queued, and the room set aside for them.
    #[cfg(test)]
    fn held(&self) -> (usize, usize) {
        let s = lock(&self.0);
        (s.buf.len(), s.buf.capacity())
    }
}

impl Drop for Sender {
    fn drop(&mut self) {
        let waker = {
            let mut s = lock(&self.0);
            s.writer_gone = true;
            s.reader.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }
}

/// The session's end.
#[derive(Debug)]
pub(crate) struct Receiver(Shared);

impl Receiver {
    /// Moves what is queued into `out`; the number of bytes moved, 0 at the end of the stream.
    pub(crate) fn poll_read(&mut self, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<usize> {
        let mut s = lock(&self.0);
        if s.buf.is_empty() {
            if s.writer_gone || out.remaining() == 0 {
                return Poll::Ready(0);
            }
            s.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let (first, second) = s.buf.as_slices();
        let a = first.len().min(out.remaining());
        out.put_slice(first.get(..a).unwrap_or_default());
        let b = second.len().min(out.remaining());
        out.put_slice(second.get(..b).unwrap_or_default());
        let n = a.saturating_add(b);
        s.buf.drain(..n);
        if s.buf.is_empty() {
            s.buf.shrink_to(KEPT_CAPACITY);
        }
        Poll::Ready(n)
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        let mut s = lock(&self.0);
        s.reader_gone = true;
        s.buf = VecDeque::new();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(rx: &mut Receiver, room: usize) -> Poll<Vec<u8>> {
        let mut storage = vec![0u8; room];
        let mut buf = ReadBuf::new(&mut storage);
        let mut cx = Context::from_waker(Waker::noop());
        match rx.poll_read(&mut cx, &mut buf) {
            Poll::Ready(_) => Poll::Ready(buf.filled().to_vec()),
            Poll::Pending => Poll::Pending,
        }
    }

    #[test]
    fn bytes_sent_one_at_a_time_cost_about_a_byte_each() {
        let (tx, mut rx) = queue();
        for _ in 0..100_000 {
            assert!(tx.send(b"x"));
        }
        let (len, capacity) = tx.held();
        assert_eq!(len, 100_000);
        assert!(capacity <= 2 * len, "{capacity} bytes set aside for {len}");
        let mut got = 0;
        while got < len {
            let Poll::Ready(chunk) = read(&mut rx, 4096) else {
                panic!("data was queued");
            };
            got += chunk.len();
        }
        let (len, capacity) = tx.held();
        assert_eq!(len, 0);
        assert!(capacity <= 2 * KEPT_CAPACITY, "{capacity} bytes kept");
    }

    #[test]
    fn order_end_of_stream_and_a_reader_that_left() {
        let (tx, mut rx) = queue();
        assert_eq!(read(&mut rx, 8), Poll::Pending);
        assert!(tx.send(b"abc"));
        assert!(tx.send(b""));
        assert!(tx.send(b"def"));
        assert_eq!(read(&mut rx, 4), Poll::Ready(b"abcd".to_vec()));
        drop(tx);
        assert_eq!(read(&mut rx, 4), Poll::Ready(b"ef".to_vec()));
        assert_eq!(read(&mut rx, 4), Poll::Ready(Vec::new()));

        let (tx, rx) = queue();
        drop(rx);
        assert!(!tx.send(b"abc"));
        assert_eq!(tx.held().0, 0);
    }
}
