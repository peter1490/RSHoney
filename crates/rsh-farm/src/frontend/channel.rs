//! An in-memory frontend: streams and datagrams are injected by the caller.
//!
//! Used by tests and as the model for a userspace network stack: nothing here touches a
//! kernel socket.

use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::{BoxFuture, BoxedIo};
use tokio::io::DuplexStream;
use tokio::sync::mpsc;

use super::{
    Accepted, Datagram, DatagramReply, Endpoint, EndpointStatus, Frontend, FrontendCounters,
    Inbound,
};

/// Replies collected by a [`ChannelFrontend`].
#[derive(Debug, Default)]
pub struct CollectedReplies {
    items: Mutex<Vec<(SocketAddr, Bytes)>>,
}

impl CollectedReplies {
    /// Everything sent so far.
    pub fn take(&self) -> Vec<(SocketAddr, Bytes)> {
        std::mem::take(&mut *self.items.lock())
    }
}

impl DatagramReply for CollectedReplies {
    fn send(&self, peer: SocketAddr, payload: Bytes) -> BoxFuture<'_, io::Result<()>> {
        self.items.lock().push((peer, payload));
        Box::pin(async { Ok(()) })
    }
}

/// The in-memory frontend.
pub struct ChannelFrontend {
    tx: mpsc::Sender<Inbound>,
    rx: Mutex<Option<mpsc::Receiver<Inbound>>>,
    dtx: mpsc::Sender<Inbound>,
    drx: Mutex<Option<mpsc::Receiver<Inbound>>>,
    served: Mutex<HashSet<Endpoint>>,
    accepted: AtomicU64,
    datagrams: AtomicU64,
    replies: Arc<CollectedReplies>,
}

impl std::fmt::Debug for ChannelFrontend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelFrontend").finish_non_exhaustive()
    }
}

impl ChannelFrontend {
    /// A frontend whose inbound queue holds `queue` items.
    pub fn new(queue: usize) -> Self {
        let (tx, rx) = mpsc::channel(queue.max(1));
        let (dtx, drx) = mpsc::channel(queue.max(1));
        Self {
            tx,
            rx: Mutex::new(Some(rx)),
            dtx,
            drx: Mutex::new(Some(drx)),
            served: Mutex::new(HashSet::new()),
            accepted: AtomicU64::new(0),
            datagrams: AtomicU64::new(0),
            replies: Arc::new(CollectedReplies::default()),
        }
    }

    /// Opens a stream from `peer` to `endpoint` and returns the attacker's end. `None` when
    /// the endpoint is not served (connection refused).
    pub async fn connect(
        &self,
        peer: SocketAddr,
        endpoint: Endpoint,
        buffer: usize,
    ) -> Option<DuplexStream> {
        if !self.served.lock().contains(&endpoint) {
            return None;
        }
        let (client, server) = tokio::io::duplex(buffer.max(64));
        let io: BoxedIo = Box::new(server);
        self.tx
            .send(Inbound::Stream(Accepted {
                io,
                peer,
                endpoint,
                abort: None,
                client_syn: None,
            }))
            .await
            .ok()?;
        self.accepted.fetch_add(1, Ordering::Relaxed);
        Some(client)
    }

    /// Delivers a datagram; replies are collected in [`Self::replies`].
    pub async fn datagram(&self, peer: SocketAddr, endpoint: Endpoint, payload: Bytes) -> bool {
        if !self.served.lock().contains(&endpoint) {
            return false;
        }
        self.datagrams.fetch_add(1, Ordering::Relaxed);
        self.dtx
            .send(Inbound::Datagram(Datagram {
                endpoint,
                peer,
                payload,
                reply: self.replies.clone(),
            }))
            .await
            .is_ok()
    }

    /// Datagram replies.
    pub fn replies(&self) -> &CollectedReplies {
        &self.replies
    }
}

impl Frontend for ChannelFrontend {
    fn name(&self) -> &'static str {
        "channel"
    }

    fn set_endpoints(&self, endpoints: Vec<Endpoint>) -> BoxFuture<'_, Vec<EndpointStatus>> {
        let mut served = self.served.lock();
        served.clear();
        let mut out = Vec::new();
        for e in endpoints {
            served.insert(e);
            out.push(EndpointStatus {
                endpoint: e,
                bound: Ok(e.addr),
            });
        }
        Box::pin(async move { out })
    }

    fn bound(&self) -> Vec<(Endpoint, SocketAddr)> {
        self.served.lock().iter().map(|e| (*e, e.addr)).collect()
    }

    fn take_inbound(&self) -> Option<mpsc::Receiver<Inbound>> {
        self.rx.lock().take()
    }

    fn take_datagrams(&self) -> Option<mpsc::Receiver<Inbound>> {
        self.drx.lock().take()
    }

    fn counters(&self) -> FrontendCounters {
        FrontendCounters {
            accepted: self.accepted.load(Ordering::Relaxed),
            datagrams: self.datagrams.load(Ordering::Relaxed),
            ..FrontendCounters::default()
        }
    }

    fn shutdown(&self) -> BoxFuture<'_, ()> {
        self.served.lock().clear();
        Box::pin(async {})
    }
}
