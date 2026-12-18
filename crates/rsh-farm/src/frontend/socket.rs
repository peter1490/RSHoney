//! Plain kernel sockets.
//!
//! Each logical endpoint is bound at its decoy address and port, or at the address the
//! configuration maps it to (`frontend.bind_map`), or on port 0 in tests
//! (`frontend.ephemeral_ports`). Accepted streams carry the logical endpoint, never the bind
//! address, so everything above sees what the attacker addressed.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::{BoxFuture, Transport};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::{
    Accepted, ConnAbort, Datagram, DatagramReply, Endpoint, EndpointStatus, Frontend,
    FrontendCounters, Inbound,
};
use crate::config::FrontendConfig;

/// A TCP stream that can be reset (SO_LINGER 0) when dropped.
#[derive(Debug)]
pub struct SocketIo {
    stream: TcpStream,
    reset: Arc<AtomicBool>,
}

impl AsyncRead for SocketIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for SocketIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.reset.load(Ordering::Acquire) {
            // A reset connection is not shut down gracefully: no FIN before the RST.
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl Drop for SocketIo {
    fn drop(&mut self) {
        if self.reset.load(Ordering::Acquire) {
            let _ = self.stream.set_zero_linger();
        }
    }
}

#[derive(Debug)]
struct ResetFlag(Arc<AtomicBool>);

impl ConnAbort for ResetFlag {
    fn reset(&self) {
        self.0.store(true, Ordering::Release);
    }
}

struct UdpReply(Arc<UdpSocket>);

impl DatagramReply for UdpReply {
    fn send(&self, peer: SocketAddr, payload: Bytes) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move { self.0.send_to(&payload, peer).await.map(|_| ()) })
    }
}

struct Running {
    bound: SocketAddr,
    cancel: CancellationToken,
}

#[derive(Default)]
struct Counters {
    accepted: AtomicU64,
    datagrams: AtomicU64,
    datagrams_dropped: AtomicU64,
    accept_errors: AtomicU64,
}

/// The plain-socket frontend.
pub struct SocketFrontend {
    cfg: FrontendConfig,
    tx: mpsc::Sender<Inbound>,
    rx: Mutex<Option<mpsc::Receiver<Inbound>>>,
    dtx: mpsc::Sender<Inbound>,
    drx: Mutex<Option<mpsc::Receiver<Inbound>>>,
    running: tokio::sync::Mutex<HashMap<Endpoint, Running>>,
    bound: Mutex<Vec<(Endpoint, SocketAddr)>>,
    counters: Arc<Counters>,
    shutdown: CancellationToken,
}

impl std::fmt::Debug for SocketFrontend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocketFrontend")
            .field("bound", &*self.bound.lock())
            .finish_non_exhaustive()
    }
}

impl SocketFrontend {
    /// A frontend with nothing bound yet.
    pub fn new(cfg: FrontendConfig) -> Self {
        let (tx, rx) = mpsc::channel(cfg.accept_queue.max(1));
        let (dtx, drx) = mpsc::channel(cfg.datagram_queue.max(1));
        Self {
            cfg,
            tx,
            rx: Mutex::new(Some(rx)),
            dtx,
            drx: Mutex::new(Some(drx)),
            running: tokio::sync::Mutex::new(HashMap::new()),
            bound: Mutex::new(Vec::new()),
            counters: Arc::new(Counters::default()),
            shutdown: CancellationToken::new(),
        }
    }

    fn bind_addr(&self, ep: &Endpoint) -> SocketAddr {
        let ip = self
            .cfg
            .bind_map
            .get(&ep.addr.ip())
            .copied()
            .unwrap_or(ep.addr.ip());
        let port = if self.cfg.ephemeral_ports {
            0
        } else {
            ep.addr.port()
        };
        SocketAddr::new(ip, port)
    }

    async fn open(&self, ep: Endpoint) -> Result<Running, String> {
        let addr = self.bind_addr(&ep);
        let cancel = self.shutdown.child_token();
        match ep.transport {
            Transport::Tcp => {
                let listener = TcpListener::bind(addr)
                    .await
                    .map_err(|e| format!("bind {addr}: {e}"))?;
                let bound = listener.local_addr().map_err(|e| e.to_string())?;
                tokio::spawn(accept_loop(
                    listener,
                    ep,
                    self.tx.clone(),
                    cancel.clone(),
                    self.counters.clone(),
                ));
                Ok(Running { bound, cancel })
            }
            Transport::Udp => {
                let socket = UdpSocket::bind(addr)
                    .await
                    .map_err(|e| format!("bind {addr}: {e}"))?;
                let bound = socket.local_addr().map_err(|e| e.to_string())?;
                tokio::spawn(udp_loop(
                    Arc::new(socket),
                    ep,
                    self.dtx.clone(),
                    cancel.clone(),
                    self.counters.clone(),
                    self.cfg.max_datagram_bytes,
                ));
                Ok(Running { bound, cancel })
            }
        }
    }
}

async fn accept_loop(
    listener: TcpListener,
    ep: Endpoint,
    tx: mpsc::Sender<Inbound>,
    cancel: CancellationToken,
    counters: Arc<Counters>,
) {
    loop {
        // Wait for room first: a saturated node stops accepting (back-pressure).
        let permit = tokio::select! {
            () = cancel.cancelled() => return,
            p = tx.reserve() => match p {
                Ok(p) => p,
                Err(_) => return,
            },
        };
        let accepted = tokio::select! {
            () = cancel.cancelled() => return,
            a = listener.accept() => a,
        };
        match accepted {
            Ok((stream, peer)) => {
                let _ = stream.set_nodelay(true);
                counters.accepted.fetch_add(1, Ordering::Relaxed);
                let flag = Arc::new(AtomicBool::new(false));
                permit.send(Inbound::Stream(Accepted {
                    io: Box::new(SocketIo {
                        stream,
                        reset: flag.clone(),
                    }),
                    peer,
                    endpoint: ep,
                    abort: Some(Arc::new(ResetFlag(flag))),
                    client_syn: None,
                }));
            }
            Err(e) => {
                counters.accept_errors.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(endpoint = %ep, error = %e, "accept failed");
                drop(permit);
                // Out of descriptors and similar: do not spin.
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        }
    }
}

async fn udp_loop(
    socket: Arc<UdpSocket>,
    ep: Endpoint,
    tx: mpsc::Sender<Inbound>,
    cancel: CancellationToken,
    counters: Arc<Counters>,
    max: usize,
) {
    let reply: Arc<dyn DatagramReply> = Arc::new(UdpReply(socket.clone()));
    let mut buf = vec![0u8; max.clamp(1, 65_535)];
    loop {
        let r = tokio::select! {
            () = cancel.cancelled() => return,
            r = socket.recv_from(&mut buf) => r,
        };
        match r {
            Ok((n, peer)) => {
                counters.datagrams.fetch_add(1, Ordering::Relaxed);
                let payload = Bytes::copy_from_slice(buf.get(..n).unwrap_or_default());
                let d = Inbound::Datagram(Datagram {
                    endpoint: ep,
                    peer,
                    payload,
                    reply: reply.clone(),
                });
                if tx.try_send(d).is_err() {
                    counters.datagrams_dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(e) => {
                tracing::debug!(endpoint = %ep, error = %e, "recv failed");
            }
        }
    }
}

impl Frontend for SocketFrontend {
    fn name(&self) -> &'static str {
        "socket"
    }

    fn set_endpoints(&self, endpoints: Vec<Endpoint>) -> BoxFuture<'_, Vec<EndpointStatus>> {
        Box::pin(async move {
            let mut running = self.running.lock().await;
            let wanted: std::collections::HashSet<Endpoint> = endpoints.iter().copied().collect();
            let gone: Vec<Endpoint> = running
                .keys()
                .filter(|e| !wanted.contains(e))
                .copied()
                .collect();
            for e in gone {
                if let Some(r) = running.remove(&e) {
                    r.cancel.cancel();
                }
            }
            let mut out = Vec::with_capacity(endpoints.len());
            for ep in endpoints {
                if let Some(r) = running.get(&ep) {
                    out.push(EndpointStatus {
                        endpoint: ep,
                        bound: Ok(r.bound),
                    });
                    continue;
                }
                match self.open(ep).await {
                    Ok(r) => {
                        out.push(EndpointStatus {
                            endpoint: ep,
                            bound: Ok(r.bound),
                        });
                        running.insert(ep, r);
                    }
                    Err(e) => {
                        tracing::error!(endpoint = %ep, error = %e, "cannot serve endpoint");
                        out.push(EndpointStatus {
                            endpoint: ep,
                            bound: Err(e),
                        });
                    }
                }
            }
            *self.bound.lock() = running.iter().map(|(e, r)| (*e, r.bound)).collect();
            out
        })
    }

    fn bound(&self) -> Vec<(Endpoint, SocketAddr)> {
        self.bound.lock().clone()
    }

    fn take_inbound(&self) -> Option<mpsc::Receiver<Inbound>> {
        self.rx.lock().take()
    }

    fn take_datagrams(&self) -> Option<mpsc::Receiver<Inbound>> {
        self.drx.lock().take()
    }

    fn data_binder(&self) -> Option<Arc<dyn super::data::DataBinder>> {
        Some(Arc::new(super::data::SocketDataBinder::new(
            self.cfg.clone(),
        )))
    }

    fn counters(&self) -> FrontendCounters {
        FrontendCounters {
            accepted: self.counters.accepted.load(Ordering::Relaxed),
            datagrams: self.counters.datagrams.load(Ordering::Relaxed),
            datagrams_dropped: self.counters.datagrams_dropped.load(Ordering::Relaxed),
            accept_errors: self.counters.accept_errors.load(Ordering::Relaxed),
        }
    }

    fn shutdown(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.shutdown.cancel();
            self.running.lock().await.clear();
            self.bound.lock().clear();
        })
    }
}
