//! The egress agent's relay of a twin's non-DNS UDP to the fake internet (the
//! `rsh-udp-relay` program of the helper image).
//!
//! The twin's datagrams are intercepted in its network namespace with `TPROXY`, which keeps
//! the original destination, and written to one TCP stream to the twin's gateway, which
//! forwards it to an `rsh-fakenet` gateway listener with `datagrams: true` under the twin's
//! identifier. Answers come back on the same stream and are sent to the twin from the address
//! it had written to.
//!
//! Nothing here sends a datagram anywhere but to the twin: what the twin sends leaves only as
//! frames on the one configured TCP connection. When that connection is down, datagrams are
//! dropped. An answer is delivered only for a flow the twin opened itself.
//!
//! # Framing
//!
//! The stream starts with [`MAGIC`], then frames in both directions: a two-byte big-endian
//! length, then `type` (1 = datagram), `family` (4 or 6), the twin's port, the remote port,
//! the remote address and the payload. `rsh-fakenet` (`datagram`) reads the same framing; the
//! two are kept equal by a test vector present in both crates.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::Instant;

/// Starts the stream to the fake internet.
pub const MAGIC: [u8; 4] = *b"RUD1";

/// Largest UDP payload over IPv4.
pub const MAX_DATAGRAM: usize = 65_507;

const TYPE_DATAGRAM: u8 = 1;
const FIXED: usize = 6;

/// One frame: a datagram between the twin's `port` and `remote`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub port: u16,
    pub remote: SocketAddr,
    pub payload: Vec<u8>,
}

/// Result of feeding bytes to [`parse_frame`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FrameParse {
    Complete {
        frame: Frame,
        consumed: usize,
    },
    NeedMore,
    /// Not this framing; the stream cannot be resynchronised.
    Invalid(&'static str),
}

/// Encodes one frame. `None` when it does not fit the two-byte length.
pub fn encode_frame(port: u16, remote: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    let address: Vec<u8> = match remote.ip() {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    };
    let body = FIXED
        .checked_add(address.len())?
        .checked_add(payload.len())?;
    let length = u16::try_from(body).ok()?;
    let mut out = Vec::with_capacity(body.saturating_add(2));
    out.extend_from_slice(&length.to_be_bytes());
    out.push(TYPE_DATAGRAM);
    out.push(if remote.is_ipv4() { 4 } else { 6 });
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(&remote.port().to_be_bytes());
    out.extend_from_slice(&address);
    out.extend_from_slice(payload);
    Some(out)
}

/// Parses the frame at the start of `buf`, with a payload of at most `max_payload` bytes.
pub fn parse_frame(buf: &[u8], max_payload: usize) -> FrameParse {
    let &[l0, l1, ref rest @ ..] = buf else {
        return FrameParse::NeedMore;
    };
    let length = usize::from(u16::from_be_bytes([l0, l1]));
    let Some(&kind) = rest.first() else {
        return FrameParse::NeedMore;
    };
    if kind != TYPE_DATAGRAM {
        return FrameParse::Invalid("unknown frame type");
    }
    let Some(&family) = rest.get(1) else {
        return FrameParse::NeedMore;
    };
    let address = match family {
        4 => 4,
        6 => 16,
        _ => return FrameParse::Invalid("unknown address family"),
    };
    let header = FIXED.saturating_add(address);
    let Some(payload) = length.checked_sub(header) else {
        return FrameParse::Invalid("frame shorter than its header");
    };
    if payload > max_payload {
        return FrameParse::Invalid("datagram over the size limit");
    }
    let Some(body) = rest.get(..length) else {
        return FrameParse::NeedMore;
    };
    let (Some(&[p0, p1, r0, r1]), Some(remote), Some(payload)) = (
        body.get(2..FIXED)
            .and_then(|b| <&[u8; 4]>::try_from(b).ok()),
        body.get(FIXED..header),
        body.get(header..),
    ) else {
        return FrameParse::Invalid("frame shorter than its header");
    };
    let remote = if let Ok(a) = <[u8; 4]>::try_from(remote) {
        IpAddr::V4(Ipv4Addr::from(a))
    } else if let Ok(a) = <[u8; 16]>::try_from(remote) {
        IpAddr::V6(Ipv6Addr::from(a))
    } else {
        return FrameParse::Invalid("bad address");
    };
    FrameParse::Complete {
        frame: Frame {
            port: u16::from_be_bytes([p0, p1]),
            remote: SocketAddr::new(remote, u16::from_be_bytes([r0, r1])),
            payload: payload.to_vec(),
        },
        consumed: length.saturating_add(2),
    }
}

/// Bounds of the relay. The defaults keep it within a few MiB.
#[derive(Clone, Copy, Debug)]
pub struct UdpRelayLimits {
    /// Larger datagrams are dropped.
    pub max_datagram: usize,
    /// Flows remembered for answers; the least recently used one is forgotten.
    pub max_flows: usize,
    /// Datagrams waiting to be written; further ones are dropped.
    pub queue: usize,
    pub connect_timeout: Duration,
    pub write_timeout: Duration,
    /// Least time between two connection attempts.
    pub retry: Duration,
}

impl Default for UdpRelayLimits {
    fn default() -> Self {
        Self {
            max_datagram: MAX_DATAGRAM,
            max_flows: 512,
            queue: 32,
            connect_timeout: Duration::from_secs(3),
            write_timeout: Duration::from_secs(5),
            retry: Duration::from_millis(500),
        }
    }
}

/// A datagram the twin sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TwinDatagram {
    pub twin: SocketAddr,
    /// Where the twin sent it.
    pub remote: SocketAddr,
    pub payload: Vec<u8>,
}

/// Delivers an answer to the twin, from the address it had written to.
pub trait ReplySink: Send {
    fn reply(&mut self, remote: SocketAddr, twin: SocketAddr, payload: &[u8]);
}

/// What the relay did, for its log and for tests.
#[derive(Debug, Default)]
pub struct UdpRelayCounters {
    /// Datagrams written to the gateway.
    pub sent: AtomicU64,
    /// Datagrams dropped: too large, or the gateway not reachable.
    pub dropped: AtomicU64,
    /// Answers delivered to the twin.
    pub replies: AtomicU64,
    /// Answers for no flow of the twin, dropped.
    pub unsolicited: AtomicU64,
}

struct Flows {
    map: HashMap<(u16, SocketAddr), (SocketAddr, u64)>,
    clock: u64,
    max: usize,
}

impl Flows {
    fn open(&mut self, twin: SocketAddr, remote: SocketAddr) {
        self.clock = self.clock.wrapping_add(1);
        let key = (twin.port(), remote);
        if self.map.len() >= self.max
            && !self.map.contains_key(&key)
            && let Some(oldest) = self
                .map
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(k, _)| *k)
        {
            self.map.remove(&oldest);
        }
        self.map.insert(key, (twin, self.clock));
    }

    fn twin(&mut self, port: u16, remote: SocketAddr) -> Option<SocketAddr> {
        self.clock = self.clock.wrapping_add(1);
        let entry = self.map.get_mut(&(port, remote))?;
        entry.1 = self.clock;
        Some(entry.0)
    }
}

async fn read_from(stream: Option<&mut TcpStream>, buf: &mut [u8]) -> io::Result<usize> {
    match stream {
        Some(s) => s.read(buf).await,
        None => std::future::pending().await,
    }
}

async fn connect(upstream: SocketAddr, limits: &UdpRelayLimits) -> Option<TcpStream> {
    let mut stream = tokio::time::timeout(limits.connect_timeout, TcpStream::connect(upstream))
        .await
        .ok()?
        .ok()?;
    let _ = stream.set_nodelay(true);
    write(&mut stream, &MAGIC, limits).await.then_some(stream)
}

async fn write(stream: &mut TcpStream, bytes: &[u8], limits: &UdpRelayLimits) -> bool {
    matches!(
        tokio::time::timeout(limits.write_timeout, stream.write_all(bytes)).await,
        Ok(Ok(()))
    )
}

/// Relays between `inbound` (the twin's datagrams) and the gateway at `upstream`, until
/// `inbound` closes. The connection is made when the first datagram arrives and again after it
/// fails.
pub async fn relay_udp(
    upstream: SocketAddr,
    limits: UdpRelayLimits,
    mut inbound: mpsc::Receiver<TwinDatagram>,
    mut sink: impl ReplySink,
    counters: Arc<UdpRelayCounters>,
) {
    let max = limits.max_datagram.min(MAX_DATAGRAM);
    let mut stream: Option<TcpStream> = None;
    let mut received: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; 4096];
    let mut retry_at = Instant::now();
    let mut flows = Flows {
        map: HashMap::new(),
        clock: 0,
        max: limits.max_flows.max(1),
    };
    let count = |c: &AtomicU64| {
        c.fetch_add(1, Ordering::Relaxed);
    };
    loop {
        tokio::select! {
            datagram = inbound.recv() => {
                let Some(datagram) = datagram else { return };
                let frame = (datagram.payload.len() <= max)
                    .then(|| {
                        encode_frame(datagram.twin.port(), datagram.remote, &datagram.payload)
                    })
                    .flatten();
                let Some(frame) = frame else {
                    count(&counters.dropped);
                    continue;
                };
                if stream.is_none() && Instant::now() >= retry_at {
                    retry_at = Instant::now() + limits.retry;
                    received.clear();
                    stream = connect(upstream, &limits).await;
                }
                let Some(s) = stream.as_mut() else {
                    count(&counters.dropped);
                    continue;
                };
                // The flow is known before the answer can arrive.
                flows.open(datagram.twin, datagram.remote);
                if write(s, &frame, &limits).await {
                    count(&counters.sent);
                } else {
                    count(&counters.dropped);
                    stream = None;
                }
            }
            read = read_from(stream.as_mut(), &mut chunk) => {
                let n = read.unwrap_or(0);
                if n == 0 {
                    stream = None;
                    received.clear();
                    continue;
                }
                received.extend_from_slice(chunk.get(..n).unwrap_or_default());
                loop {
                    match parse_frame(&received, max) {
                        FrameParse::Complete { frame, consumed } => {
                            received.drain(..consumed.min(received.len()));
                            match flows.twin(frame.port, frame.remote) {
                                Some(twin) => {
                                    sink.reply(frame.remote, twin, &frame.payload);
                                    count(&counters.replies);
                                }
                                None => count(&counters.unsolicited),
                            }
                        }
                        FrameParse::NeedMore => break,
                        FrameParse::Invalid(_) => {
                            stream = None;
                            received.clear();
                            break;
                        }
                    }
                }
            }
        }
    }
}

/// The transparent sockets of the relay (`TPROXY`): receiving with the original destination,
/// answering from it. Needs `CAP_NET_ADMIN` or `CAP_NET_RAW` in the twin's namespace.
#[cfg(target_os = "linux")]
pub mod linux {
    use std::collections::HashMap;
    use std::io::{self, IoSliceMut};
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::sync::Arc;

    use nix::sys::socket::{
        AddressFamily, ControlMessageOwned, MsgFlags, SockFlag, SockType, SockaddrIn, bind,
        recvmsg, sendto, setsockopt, socket, sockopt,
    };
    use tokio::io::Interest;
    use tokio::net::UdpSocket;
    use tokio::sync::mpsc;

    use super::{
        MAX_DATAGRAM, ReplySink, TwinDatagram, UdpRelayCounters, UdpRelayLimits, relay_udp,
    };

    /// Sockets kept for answering, one per remote address.
    const MAX_REPLY_SOCKETS: usize = 128;

    fn transparent_socket() -> io::Result<OwnedFd> {
        let fd = socket(
            AddressFamily::Inet,
            SockType::Datagram,
            SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
            None,
        )?;
        setsockopt(&fd, sockopt::IpTransparent, &true)?;
        setsockopt(&fd, sockopt::ReuseAddr, &true)?;
        Ok(fd)
    }

    fn bound_to(fd: &OwnedFd, address: SocketAddrV4) -> io::Result<()> {
        bind(fd.as_raw_fd(), &SockaddrIn::from(address))?;
        Ok(())
    }

    /// The socket `TPROXY` hands the twin's datagrams to.
    pub fn listener(address: SocketAddrV4) -> io::Result<OwnedFd> {
        let fd = transparent_socket()?;
        setsockopt(&fd, sockopt::Ipv4OrigDstAddr, &true)?;
        bound_to(&fd, address)?;
        Ok(fd)
    }

    /// One datagram with its source and original destination. `None` for one that cannot be
    /// relayed: truncated, or without both addresses.
    fn receive(fd: &impl AsRawFd, buf: &mut [u8]) -> io::Result<Option<TwinDatagram>> {
        let mut control = nix::cmsg_space!(nix::libc::sockaddr_in);
        let mut iov = [IoSliceMut::new(buf)];
        let message = recvmsg::<SockaddrIn>(
            fd.as_raw_fd(),
            &mut iov,
            Some(&mut control),
            MsgFlags::MSG_DONTWAIT,
        )?;
        let length = message.bytes;
        let truncated = message
            .flags
            .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC);
        let source = message.address;
        let original = message.cmsgs()?.find_map(|c| match c {
            ControlMessageOwned::Ipv4OrigDstAddr(a) => Some(SocketAddrV4::new(
                Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)),
                u16::from_be(a.sin_port),
            )),
            _ => None,
        });
        let (false, Some(source), Some(original)) = (truncated, source, original) else {
            return Ok(None);
        };
        Ok(Some(TwinDatagram {
            twin: SocketAddr::V4(SocketAddrV4::new(source.ip(), source.port())),
            remote: SocketAddr::V4(original),
            payload: buf.get(..length).unwrap_or_default().to_vec(),
        }))
    }

    /// Answers sent from the address the twin wrote to.
    #[derive(Default)]
    struct Answers {
        sockets: HashMap<SocketAddrV4, OwnedFd>,
    }

    impl ReplySink for Answers {
        fn reply(&mut self, remote: SocketAddr, twin: SocketAddr, payload: &[u8]) {
            let (SocketAddr::V4(remote), SocketAddr::V4(twin)) = (remote, twin) else {
                return;
            };
            if !self.sockets.contains_key(&remote) {
                if self.sockets.len() >= MAX_REPLY_SOCKETS {
                    self.sockets.clear();
                }
                let socket = transparent_socket().and_then(|fd| {
                    bound_to(&fd, remote)?;
                    Ok(fd)
                });
                match socket {
                    Ok(fd) => {
                        self.sockets.insert(remote, fd);
                    }
                    Err(e) => {
                        eprintln!("rsh-udp-relay: cannot answer from {remote}: {e}");
                        return;
                    }
                }
            }
            if let Some(fd) = self.sockets.get(&remote) {
                // A full buffer or a closed port loses the datagram, as UDP may.
                let _ = sendto(
                    fd.as_raw_fd(),
                    payload,
                    &SockaddrIn::from(twin),
                    MsgFlags::MSG_DONTWAIT,
                );
            }
        }
    }

    /// Runs the relay on the `TPROXY` port `listen`, towards the gateway at `upstream`.
    pub async fn run(
        listen: SocketAddrV4,
        upstream: SocketAddr,
        limits: UdpRelayLimits,
    ) -> io::Result<()> {
        let socket = UdpSocket::from_std(listener(listen)?.into())?;
        let (tx, rx) = mpsc::channel(limits.queue.max(1));
        let counters = Arc::new(UdpRelayCounters::default());
        let relay = tokio::spawn(relay_udp(
            upstream,
            limits,
            rx,
            Answers::default(),
            counters,
        ));
        let mut buf = vec![0u8; MAX_DATAGRAM];
        pump(
            &socket,
            || receive(&socket, &mut buf),
            &tx,
            || relay.is_finished(),
        )
        .await
    }

    /// Queues what `read` takes off `socket`, until `ended` says nobody takes it any more.
    ///
    /// The reads go through [`UdpSocket::async_io`], which counts against the task's
    /// cooperative budget: a twin that sends without pause does not keep this loop from
    /// yielding to the task that forwards. (`readable` and `try_io` do not count.)
    async fn pump(
        socket: &UdpSocket,
        mut read: impl FnMut() -> io::Result<Option<TwinDatagram>>,
        tx: &mpsc::Sender<TwinDatagram>,
        ended: impl Fn() -> bool,
    ) -> io::Result<()> {
        loop {
            match socket.async_io(Interest::READABLE, &mut read).await {
                Ok(Some(datagram)) => {
                    // A full queue drops the datagram.
                    let _ = tx.try_send(datagram);
                }
                Ok(None) => {}
                Err(e) => {
                    eprintln!("rsh-udp-relay: receive: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
            if ended() {
                return Err(io::Error::other("the relay task ended"));
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use super::*;

        /// A socket that is readable all the time, on the one thread the relay has: the
        /// task that forwards must still get its turn.
        #[tokio::test]
        async fn a_flood_does_not_keep_the_loop_to_itself() {
            let socket = UdpSocket::bind("127.0.0.1:0").await.expect("socket");
            let address = socket.local_addr().expect("address");
            // Never taken off the socket: it stays readable.
            socket.send_to(b"x", address).await.expect("send");
            let (tx, mut rx) = mpsc::channel(1);
            let reads = Arc::new(AtomicUsize::new(0));
            let counted = reads.clone();
            let forwarder = tokio::spawn(async move {
                let _ = rx.recv().await;
                counted.load(Ordering::SeqCst)
            });
            let read = || {
                // The end of the flood, for a loop that would never yield.
                if reads.fetch_add(1, Ordering::SeqCst) >= 100_000 {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                Ok(Some(TwinDatagram {
                    twin: address,
                    remote: address,
                    payload: Vec::new(),
                }))
            };
            tokio::select! {
                ended = pump(&socket, read, &tx, || false) => panic!("{ended:?}"),
                seen = forwarder => {
                    let seen = seen.expect("forwarder");
                    assert!(seen < 10_000, "ran after {seen} datagrams");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// The same bytes are asserted in `rsh-fakenet` (`datagram`), which reads this framing.
    #[test]
    fn test_vector_shared_with_the_fake_internet() {
        let bytes = [
            0, 12, 1, 4, 0xc0, 0x01, 0, 123, 192, 0, 2, 7, b'h', b'i', //
        ];
        let remote: SocketAddr = "192.0.2.7:123".parse().unwrap();
        assert_eq!(MAGIC, *b"RUD1");
        assert_eq!(encode_frame(49153, remote, b"hi").unwrap(), bytes);
        assert_eq!(
            parse_frame(&bytes, 2),
            FrameParse::Complete {
                frame: Frame {
                    port: 49153,
                    remote,
                    payload: b"hi".to_vec()
                },
                consumed: bytes.len()
            }
        );
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..300),
                                       max in 0usize..300) {
            if let FrameParse::Complete { frame, consumed } = parse_frame(&data, max) {
                prop_assert!(consumed <= data.len());
                prop_assert!(frame.payload.len() <= max);
            }
        }

        #[test]
        fn round_trips(port: u16, rport: u16, v6: bool, a: [u8; 16],
                       payload in proptest::collection::vec(any::<u8>(), 0..2000),
                       cut in 0usize..2000) {
            let ip = if v6 {
                IpAddr::from(a)
            } else {
                IpAddr::from([a[0], a[1], a[2], a[3]])
            };
            let remote = SocketAddr::new(ip, rport);
            let bytes = encode_frame(port, remote, &payload).unwrap();
            prop_assert_eq!(
                parse_frame(&bytes, payload.len()),
                FrameParse::Complete {
                    frame: Frame { port, remote, payload: payload.clone() },
                    consumed: bytes.len()
                }
            );
            prop_assert_eq!(
                parse_frame(&bytes[..cut % bytes.len()], payload.len()),
                FrameParse::NeedMore
            );
        }
    }

    #[test]
    fn the_flow_table_is_bounded_and_keeps_what_is_used() {
        let mut flows = Flows {
            map: HashMap::new(),
            clock: 0,
            max: 2,
        };
        let twin = |p: u16| SocketAddr::from(([10, 0, 0, 2], p));
        let remote = SocketAddr::from(([192, 0, 2, 1], 9));
        flows.open(twin(1), remote);
        flows.open(twin(2), remote);
        assert_eq!(flows.twin(1, remote), Some(twin(1)));
        flows.open(twin(3), remote);
        assert_eq!(flows.map.len(), 2);
        assert_eq!(flows.twin(2, remote), None, "the unused flow is forgotten");
        assert_eq!(flows.twin(1, remote), Some(twin(1)));
        assert_eq!(flows.twin(3, remote), Some(twin(3)));
        assert_eq!(flows.twin(3, twin(9)), None);
    }
}
