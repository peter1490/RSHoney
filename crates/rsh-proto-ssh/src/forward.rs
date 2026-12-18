//! Forwarding decided by the caller.
//!
//! The engine never connects or listens anywhere. Without a [`ForwardPolicy`] the persona
//! answers `direct-tcpip` channels and `tcpip-forward` requests on its own (refuse, or accept
//! and discard). A policy may instead decide each request, and may hand a `direct-tcpip`
//! channel to a stream it supplies (a sandboxed relay, an emulated service), or feed
//! connections into a granted remote forward, which the engine then opens to the client as
//! `forwarded-tcpip` channels. Whatever flows through those channels is relayed byte for
//! byte between the client and the caller's stream.

use rsh_base::{BoxFuture, BoxedIo, ConnInfo};
use tokio::sync::mpsc;

/// A client's `direct-tcpip` channel request (local forwarding, `ssh -L` / `-W`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectTcpipRequest {
    /// The connection.
    pub conn: ConnInfo,
    /// User name the client authenticated as.
    pub username: String,
    /// Principal chosen by the authentication policy.
    pub principal: String,
    /// Host the client wants to reach (as sent, lossy).
    pub host: String,
    /// Port the client wants to reach.
    pub port: u32,
    /// Originator address the client reported.
    pub originator: String,
    /// Originator port the client reported.
    pub originator_port: u32,
}

/// The policy's answer to a `direct-tcpip` request.
pub enum ForwardDecision {
    /// Do what the persona's `connection.direct_tcpip` says.
    Persona,
    /// Refuse the channel with this reason code and text.
    Refuse {
        /// Reason code (RFC 4254 §5.1).
        code: u32,
        /// Description.
        description: String,
    },
    /// Confirm the channel, capture what the client sends, never answer.
    AcceptAndDiscard,
    /// Confirm the channel, then close it at once.
    AcceptAndClose,
    /// Confirm the channel and relay it to this stream (supplied by the caller; the engine
    /// only reads and writes it).
    Stream(BoxedIo),
}

impl std::fmt::Debug for ForwardDecision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ForwardDecision::Persona => f.write_str("Persona"),
            ForwardDecision::Refuse { code, description } => f
                .debug_struct("Refuse")
                .field("code", code)
                .field("description", description)
                .finish(),
            ForwardDecision::AcceptAndDiscard => f.write_str("AcceptAndDiscard"),
            ForwardDecision::AcceptAndClose => f.write_str("AcceptAndClose"),
            ForwardDecision::Stream(_) => f.write_str("Stream(..)"),
        }
    }
}

/// A client's `tcpip-forward` request (remote forwarding, `ssh -R`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteForwardRequest {
    /// The connection.
    pub conn: ConnInfo,
    /// User name the client authenticated as.
    pub username: String,
    /// Principal chosen by the authentication policy.
    pub principal: String,
    /// Address to bind (as sent, lossy).
    pub address: String,
    /// Port to bind (0: the server chooses).
    pub port: u32,
}

/// One connection arriving at a granted remote forward.
pub struct ForwardedConnection {
    /// Originator address reported to the client.
    pub originator: String,
    /// Originator port reported to the client.
    pub originator_port: u32,
    /// The stream to relay.
    pub stream: BoxedIo,
}

impl std::fmt::Debug for ForwardedConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForwardedConnection")
            .field("originator", &self.originator)
            .field("originator_port", &self.originator_port)
            .finish_non_exhaustive()
    }
}

/// The policy's answer to a `tcpip-forward` request.
pub enum RemoteForwardDecision {
    /// Do what the persona's `connection.tcpip_forward` says (no connection ever arrives).
    Persona,
    /// Refuse the request.
    Refuse,
    /// Grant it. Each connection sent on `connections` is opened to the client as a
    /// `forwarded-tcpip` channel and relayed. Dropping the sender ends the forward's supply.
    Accept {
        /// Port reported to the client when it asked for port 0 (`None`: the persona's
        /// `assigned_port_range`).
        bound_port: Option<u32>,
        /// Arriving connections.
        connections: mpsc::Receiver<ForwardedConnection>,
    },
}

impl std::fmt::Debug for RemoteForwardDecision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RemoteForwardDecision::Persona => f.write_str("Persona"),
            RemoteForwardDecision::Refuse => f.write_str("Refuse"),
            RemoteForwardDecision::Accept { bound_port, .. } => f
                .debug_struct("Accept")
                .field("bound_port", bound_port)
                .finish_non_exhaustive(),
        }
    }
}

/// Caller-side forwarding decisions. Every method has a default that leaves the decision to
/// the persona. Answers taking longer than the persona's `limits.forward_decision_ms` count
/// as [`ForwardDecision::Persona`].
pub trait ForwardPolicy: Send + Sync + 'static {
    /// Decides a `direct-tcpip` channel.
    fn direct_tcpip<'a>(
        &'a self,
        request: &'a DirectTcpipRequest,
    ) -> BoxFuture<'a, ForwardDecision> {
        let _ = request;
        Box::pin(async { ForwardDecision::Persona })
    }

    /// Decides a `tcpip-forward` request.
    fn tcpip_forward<'a>(
        &'a self,
        request: &'a RemoteForwardRequest,
    ) -> BoxFuture<'a, RemoteForwardDecision> {
        let _ = request;
        Box::pin(async { RemoteForwardDecision::Persona })
    }

    /// The client cancelled a granted forward (`cancel-tcpip-forward`). Must not block.
    fn cancel_tcpip_forward(&self, conn: &ConnInfo, address: &str, port: u32) {
        let _ = (conn, address, port);
    }
}
