//! How connections and datagrams reach the node.
//!
//! A [`Frontend`] serves a set of logical [`Endpoint`]s (a decoy address, port and
//! transport) and yields [`Inbound`] items: byte streams as [`rsh_base::BoxedIo`] with the
//! logical endpoint they were addressed to, and datagrams with a reply handle (sans-IO for
//! the protocol above). Nothing above this trait assumes a kernel socket: the plain-socket
//! frontend ([`socket::SocketFrontend`]) maps logical endpoints to local binds, the in-memory
//! frontend ([`channel::ChannelFrontend`]) is driven by tests, and a userspace network stack
//! can implement the same trait.
//!
//! Back-pressure: the inbound channel is bounded. When the node stops taking items (its
//! global session budget is exhausted), stream frontends stop accepting and the kernel (or
//! netstack) backlog absorbs the excess. Datagrams travel on a channel of their own
//! ([`Frontend::take_datagrams`]) that the node drains without waiting; what does not fit is
//! dropped and counted.

pub mod channel;
pub mod data;
pub mod socket;
pub mod tunnel;

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use rsh_base::{BoxFuture, BoxedIo, Transport};
use tokio::sync::mpsc;

/// A logical endpoint: what the attacker addressed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Endpoint {
    /// Decoy address and port.
    pub addr: SocketAddr,
    /// Transport.
    pub transport: Transport,
}

impl Endpoint {
    /// A TCP endpoint.
    pub fn tcp(addr: SocketAddr) -> Self {
        Self {
            addr,
            transport: Transport::Tcp,
        }
    }

    /// A UDP endpoint.
    pub fn udp(addr: SocketAddr) -> Self {
        Self {
            addr,
            transport: Transport::Udp,
        }
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let t = match self.transport {
            Transport::Tcp => "tcp",
            Transport::Udp => "udp",
        };
        write!(f, "{t}/{}", self.addr)
    }
}

/// Resets a stream (TCP RST) instead of closing it, when the stream is dropped.
pub trait ConnAbort: Send + Sync + 'static {
    /// Marks the stream for reset on drop.
    fn reset(&self);
}

/// An accepted stream.
pub struct Accepted {
    /// The byte stream.
    pub io: BoxedIo,
    /// Remote address.
    pub peer: SocketAddr,
    /// Logical endpoint contacted.
    pub endpoint: Endpoint,
    /// Reset capability, when the frontend has one.
    pub abort: Option<Arc<dyn ConnAbort>>,
    /// The client's SYN, decoded and verbatim, when the frontend saw it (userspace stacks):
    /// the raw material of a passive TCP fingerprint, attached to the connection-open event
    /// (`rshoney.connection.client_syn`).
    pub client_syn: Option<Box<rsh_netstack::ClientSyn>>,
}

impl fmt::Debug for Accepted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Accepted")
            .field("peer", &self.peer)
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

/// Sends datagrams back to peers of one endpoint.
pub trait DatagramReply: Send + Sync + 'static {
    /// Sends `payload` to `peer` from the endpoint the request arrived on.
    fn send(&self, peer: SocketAddr, payload: Bytes) -> BoxFuture<'_, io::Result<()>>;
}

/// A received datagram.
pub struct Datagram {
    /// Logical endpoint contacted.
    pub endpoint: Endpoint,
    /// Remote address.
    pub peer: SocketAddr,
    /// Payload (bounded by the frontend's datagram limit).
    pub payload: Bytes,
    /// Reply path.
    pub reply: Arc<dyn DatagramReply>,
}

impl fmt::Debug for Datagram {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Datagram")
            .field("endpoint", &self.endpoint)
            .field("peer", &self.peer)
            .field("len", &self.payload.len())
            .finish_non_exhaustive()
    }
}

/// What a frontend yields.
#[derive(Debug)]
pub enum Inbound {
    /// A new stream.
    Stream(Accepted),
    /// A datagram.
    Datagram(Datagram),
}

/// Outcome of serving one endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointStatus {
    /// The logical endpoint.
    pub endpoint: Endpoint,
    /// Where it is actually served, or why it is not.
    pub bound: Result<SocketAddr, String>,
}

/// Counters a frontend keeps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FrontendCounters {
    /// Streams accepted.
    pub accepted: u64,
    /// Datagrams received.
    pub datagrams: u64,
    /// Datagrams dropped because the node was saturated.
    pub datagrams_dropped: u64,
    /// Accept errors.
    pub accept_errors: u64,
}

/// A source of inbound connections and datagrams.
pub trait Frontend: Send + Sync + 'static {
    /// Short name for logs and metrics.
    fn name(&self) -> &'static str;
    /// Serves exactly `endpoints` from now on: opens the new ones, closes the removed ones,
    /// keeps the others untouched. Returns the status of every endpoint asked for.
    fn set_endpoints(&self, endpoints: Vec<Endpoint>) -> BoxFuture<'_, Vec<EndpointStatus>>;
    /// Where each endpoint is currently served.
    fn bound(&self) -> Vec<(Endpoint, SocketAddr)>;
    /// The inbound channel (taken once, by the node).
    fn take_inbound(&self) -> Option<mpsc::Receiver<Inbound>>;
    /// A separate channel for datagrams (taken once, by the node), so that stream
    /// back-pressure (the node waiting for a session slot) never delays or drops datagrams.
    /// Frontends without one deliver datagrams on the inbound channel.
    fn take_datagrams(&self) -> Option<mpsc::Receiver<Inbound>> {
        None
    }
    /// Data listeners on decoy addresses (FTP passive mode), when this frontend can open
    /// them (see [`data`]). Frontends without return `None`: sessions then get no
    /// `SessionCtx::data_listeners`.
    fn data_binder(&self) -> Option<Arc<dyn data::DataBinder>> {
        None
    }
    /// Counters.
    fn counters(&self) -> FrontendCounters;
    /// Closes every endpoint.
    fn shutdown(&self) -> BoxFuture<'_, ()>;
}
