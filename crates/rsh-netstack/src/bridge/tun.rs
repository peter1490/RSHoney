//! Linux TUN device as a [`PacketIo`].

use std::io;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::packet_io::PacketIo;

/// A layer-3 TUN interface (no packet-information header). Reading and writing run on two
/// tasks joined to the bridge by bounded queues; packets are dropped when a queue is full.
pub struct TunPacketIo {
    rx: mpsc::Receiver<Bytes>,
    tx: mpsc::Sender<Bytes>,
    tasks: [JoinHandle<()>; 2],
}

impl TunPacketIo {
    /// Opens (or creates) the TUN interface `name` with `mtu`. Must be called inside a tokio
    /// runtime. Needs `CAP_NET_ADMIN`; routing the decoy addresses to the interface is the
    /// caller's job.
    pub fn open(name: &str, mtu: u16, queue: usize) -> io::Result<TunPacketIo> {
        let dev = tun_rs::DeviceBuilder::new()
            .name(name)
            .mtu(mtu)
            .packet_information(false)
            .build_async()?;
        let dev = Arc::new(dev);
        let cap = queue.max(1);
        let (in_tx, in_rx) = mpsc::channel::<Bytes>(cap);
        let (out_tx, mut out_rx) = mpsc::channel::<Bytes>(cap);
        let reader_dev = dev.clone();
        let buf_len = usize::from(mtu).saturating_add(64).max(1500);
        let reader = tokio::spawn(async move {
            let mut buf = vec![0u8; buf_len];
            loop {
                match reader_dev.recv(&mut buf).await {
                    Ok(n) => {
                        let pkt = Bytes::copy_from_slice(buf.get(..n).unwrap_or(&[]));
                        if let Err(mpsc::error::TrySendError::Closed(_)) = in_tx.try_send(pkt) {
                            break;
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "TUN read failed");
                        break;
                    }
                }
            }
        });
        let writer = tokio::spawn(async move {
            while let Some(p) = out_rx.recv().await {
                if let Err(e) = dev.send(&p).await {
                    tracing::debug!(error = %e, "TUN write failed");
                }
            }
        });
        Ok(TunPacketIo {
            rx: in_rx,
            tx: out_tx,
            tasks: [reader, writer],
        })
    }
}

impl Drop for TunPacketIo {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl PacketIo for TunPacketIo {
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Bytes>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(p)) => Poll::Ready(Ok(p)),
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "TUN reader stopped",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_send(&mut self, _cx: &mut Context<'_>, packet: &Bytes) -> Poll<io::Result<()>> {
        match self.tx.try_send(packet.clone()) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => Poll::Ready(Ok(())),
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TUN writer stopped",
            ))),
        }
    }
}
