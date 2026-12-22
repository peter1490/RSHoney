//! Original destination of transparently redirected connections.
//!
//! When the network in front of the fake internet sends every twin connection to one
//! catch-all listener, the port and address the twin aimed at are not the listener's:
//!
//! * **Netfilter `REDIRECT`/`DNAT`** rewrites the destination; the kernel keeps the original
//!   in the connection-tracking entry, read back with `SO_ORIGINAL_DST` (IPv4) or
//!   `IP6T_SO_ORIGINAL_DST` (IPv6).
//! * **`TPROXY`** delivers the packets unchanged to a listener marked `IP_TRANSPARENT`; the
//!   accepted socket's local address *is* the original destination.
//!
//! Both need Linux. They go through the safe API of the `socket2` crate, so this crate stays
//! `#![forbid(unsafe_code)]`. On other systems a listener asking for either mode is refused
//! at start (fail closed: a wrong destination would mislabel every event).

use std::io;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};

/// How a catch-all TCP listener learns where a connection was going.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginalDestination {
    /// The listener's own address (no redirection in front of it).
    #[default]
    Local,
    /// Netfilter NAT (`REDIRECT`, `DNAT`): `SO_ORIGINAL_DST` on each accepted connection.
    /// Connections that were not redirected keep the local address. Linux only.
    Netfilter,
    /// `TPROXY`: the listener is bound with `IP_TRANSPARENT` (needs `CAP_NET_ADMIN`); the
    /// accepted socket's local address is the original destination. Linux only.
    Tproxy,
}

impl OriginalDestination {
    /// Whether this system supports the mode.
    pub fn supported(self) -> bool {
        match self {
            Self::Local => true,
            Self::Netfilter | Self::Tproxy => cfg!(target_os = "linux"),
        }
    }
}

/// Binds a listener for `mode` (only `Tproxy` changes how the socket is created).
pub(crate) fn bind(addr: SocketAddr, mode: OriginalDestination) -> io::Result<TcpListener> {
    match mode {
        OriginalDestination::Local | OriginalDestination::Netfilter => {
            let std = std::net::TcpListener::bind(addr)?;
            std.set_nonblocking(true)?;
            TcpListener::from_std(std)
        }
        OriginalDestination::Tproxy => bind_transparent(addr),
    }
}

#[cfg(target_os = "linux")]
fn bind_transparent(addr: SocketAddr) -> io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    if addr.is_ipv4() {
        socket.set_ip_transparent_v4(true)?;
    } else {
        socket.set_ip_transparent_v6(true)?;
    }
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    TcpListener::from_std(socket.into())
}

#[cfg(not(target_os = "linux"))]
fn bind_transparent(_addr: SocketAddr) -> io::Result<TcpListener> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TPROXY listeners need Linux",
    ))
}

/// The destination the client aimed at. `local` is the accepted socket's local address.
pub(crate) fn destination(
    stream: &TcpStream,
    mode: OriginalDestination,
    local: SocketAddr,
) -> SocketAddr {
    match mode {
        OriginalDestination::Local | OriginalDestination::Tproxy => local,
        OriginalDestination::Netfilter => netfilter_destination(stream, local).unwrap_or(local),
    }
}

#[cfg(target_os = "linux")]
fn netfilter_destination(stream: &TcpStream, local: SocketAddr) -> Option<SocketAddr> {
    let sock = socket2::SockRef::from(stream);
    // A dual-stack listener reports an IPv4 client with a mapped address, but the NAT
    // entry is an IPv4 one.
    let v4 = match local.ip() {
        std::net::IpAddr::V4(_) => true,
        std::net::IpAddr::V6(a) => a.to_ipv4_mapped().is_some(),
    };
    let original = if v4 {
        sock.original_dst_v4()
    } else {
        sock.original_dst_v6()
    };
    // ENOENT: the connection was not NATed; keep the local address.
    original.ok()?.as_socket()
}

#[cfg(not(target_os = "linux"))]
fn netfilter_destination(_stream: &TcpStream, _local: SocketAddr) -> Option<SocketAddr> {
    None
}
