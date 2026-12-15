//! Drives a [`Responder`] from two UDP sockets (IKE and NAT traversal) and a timer.
//!
//! The library never binds or sends: this loop is the reference for callers. It is shared by
//! `examples/udp_responder.rs` and the loopback test (`tests/udp.rs`).

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{AuthDecision, AuthPolicy, Env};
use rsh_proto_ike::responder::SERVICE;
use rsh_proto_ike::{Action, AuthTicket, Responder};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// Largest datagram read.
const MAX_DATAGRAM: usize = 65_535;

/// Runs until `shutdown` completes. `ike` and `natt` must be the sockets whose ports the
/// responder's configuration knows (`natt`'s port in `nat_t_ports`).
pub async fn run(
    mut responder: Responder,
    auth: Arc<dyn AuthPolicy>,
    env: Arc<dyn Env>,
    ike: UdpSocket,
    natt: UdpSocket,
    shutdown: impl Future<Output = ()>,
) -> io::Result<Responder> {
    let ike_local = ike.local_addr()?;
    let natt_local = natt.local_addr()?;
    let (tx, mut rx) = mpsc::channel::<(AuthTicket, AuthDecision)>(64);
    let mut buf_ike = vec![0u8; MAX_DATAGRAM];
    let mut buf_natt = vec![0u8; MAX_DATAGRAM];
    tokio::pin!(shutdown);
    loop {
        let wait = responder
            .next_timeout()
            .map(|due| due.saturating_sub(env.monotonic()))
            .unwrap_or(Duration::from_secs(3600));
        let actions = tokio::select! {
            r = ike.recv_from(&mut buf_ike) => {
                let (n, peer) = r?;
                responder.handle_datagram(env.monotonic(), peer, ike_local, &buf_ike[..n])
            }
            r = natt.recv_from(&mut buf_natt) => {
                let (n, peer) = r?;
                responder.handle_datagram(env.monotonic(), peer, natt_local, &buf_natt[..n])
            }
            Some((ticket, decision)) = rx.recv() => {
                responder.auth_decided(env.monotonic(), ticket, &decision)
            }
            _ = tokio::time::sleep(wait) => responder.poll_timeout(env.monotonic()),
            _ = &mut shutdown => return Ok(responder),
        };
        for action in actions {
            match action {
                Action::Send(d) => {
                    let socket = if d.local.port() == natt_local.port() {
                        &natt
                    } else {
                        &ike
                    };
                    // A failed send is the network's business, as for any UDP responder.
                    let _ = socket.send_to(&d.bytes, d.peer).await;
                }
                Action::Authorize(req) => {
                    let auth = Arc::clone(&auth);
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        let decision = auth.check(&req.conn, SERVICE, &req.credential).await;
                        let _ = tx.send((req.ticket, decision)).await;
                    });
                }
            }
        }
    }
}

/// Binds the two sockets.
pub async fn bind(ike: SocketAddr, natt: SocketAddr) -> io::Result<(UdpSocket, UdpSocket)> {
    Ok((UdpSocket::bind(ike).await?, UdpSocket::bind(natt).await?))
}
