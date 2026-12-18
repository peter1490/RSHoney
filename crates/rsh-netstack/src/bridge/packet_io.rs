//! Packet devices: the raw-IP side of the bridge.

use std::io;
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::sync::mpsc;

/// A device that carries whole IP packets (a TUN interface, a tunnel endpoint, a test pipe).
///
/// Both methods must be cancel-safe: `poll_recv` returning `Pending` loses nothing, and
/// `poll_send` either takes the packet or returns `Pending` without side effects.
pub trait PacketIo: Send + 'static {
    /// Next received packet. An error ends the bridge.
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Bytes>>;
    /// Sends one packet. Devices may drop packets when their queue is full, as hardware does.
    fn poll_send(&mut self, cx: &mut Context<'_>, packet: &Bytes) -> Poll<io::Result<()>>;
}

impl PacketIo for Box<dyn PacketIo> {
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Bytes>> {
        (**self).poll_recv(cx)
    }

    fn poll_send(&mut self, cx: &mut Context<'_>, packet: &Bytes) -> Poll<io::Result<()>> {
        (**self).poll_send(cx, packet)
    }
}

/// An in-memory device over bounded channels. Packets sent while the queue is full are
/// dropped, like a network interface's transmit queue.
#[derive(Debug)]
pub struct MemPacketIo {
    rx: mpsc::Receiver<Bytes>,
    tx: mpsc::Sender<Bytes>,
}

/// The far end of a [`MemPacketIo`]: what the tunnel (or a test) sees.
#[derive(Debug)]
pub struct MemPeer {
    /// Packets to deliver to the stack.
    pub tx: mpsc::Sender<Bytes>,
    /// Packets the stack sent.
    pub rx: mpsc::Receiver<Bytes>,
}

impl MemPacketIo {
    /// A device and its far end, each direction queueing at most `capacity` packets.
    pub fn new(capacity: usize) -> (MemPacketIo, MemPeer) {
        let cap = capacity.max(1);
        let (to_stack_tx, to_stack_rx) = mpsc::channel(cap);
        let (from_stack_tx, from_stack_rx) = mpsc::channel(cap);
        (
            MemPacketIo {
                rx: to_stack_rx,
                tx: from_stack_tx,
            },
            MemPeer {
                tx: to_stack_tx,
                rx: from_stack_rx,
            },
        )
    }

    /// Two devices wired back to back: what one sends, the other receives.
    pub fn pair(capacity: usize) -> (MemPacketIo, MemPacketIo) {
        let cap = capacity.max(1);
        let (a_tx, b_rx) = mpsc::channel(cap);
        let (b_tx, a_rx) = mpsc::channel(cap);
        (
            MemPacketIo { rx: a_rx, tx: a_tx },
            MemPacketIo { rx: b_rx, tx: b_tx },
        )
    }
}

impl PacketIo for MemPacketIo {
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Bytes>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(p)) => Poll::Ready(Ok(p)),
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "packet device closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_send(&mut self, _cx: &mut Context<'_>, packet: &Bytes) -> Poll<io::Result<()>> {
        match self.tx.try_send(packet.clone()) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => Poll::Ready(Ok(())),
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "packet device closed",
            ))),
        }
    }
}
