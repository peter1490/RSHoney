//! An in-memory network between the scenario runner and the engine: passive listeners by
//! port, control connections served by `serve_connection`.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use rsh_base::{BoxFuture, BoxedIo, ConnInfo, TestEnv};
use rsh_proto_ftp::{
    DataChannelProvider, DataError, FtpFileSystem, FtpPersona, FtpServices, PassiveListener,
    PassiveRequest, serve_connection,
};
use tokio::io::DuplexStream;
use tokio::sync::mpsc;

use crate::engine::{LabAccounts, LabTls, SNI, identities};
use crate::{net, scenario};

type Pending = (DuplexStream, SocketAddr);

#[derive(Default)]
pub struct Ports {
    pub open: BTreeMap<u16, mpsc::UnboundedSender<Pending>>,
    next: u16,
    client_port: u16,
}

#[derive(Default)]
pub struct MemNet {
    pub ports: Mutex<Ports>,
}

struct MemListener {
    net: Arc<MemNet>,
    port: u16,
    rx: mpsc::UnboundedReceiver<Pending>,
}

impl Drop for MemListener {
    fn drop(&mut self) {
        if let Ok(mut p) = self.net.ports.lock() {
            p.open.remove(&self.port);
        }
    }
}

impl PassiveListener for MemListener {
    fn local_addr(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), self.port)
    }

    fn accept<'a>(&'a mut self) -> BoxFuture<'a, Result<(BoxedIo, SocketAddr), DataError>> {
        Box::pin(async move {
            match self.rx.recv().await {
                Some((io, peer)) => Ok((Box::new(io) as BoxedIo, peer)),
                None => Err(DataError::Io("listener closed".into())),
            }
        })
    }
}

struct MemData(Arc<MemNet>);

impl DataChannelProvider for MemData {
    fn open_passive<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        request: PassiveRequest,
    ) -> BoxFuture<'a, Result<Box<dyn PassiveListener>, DataError>> {
        Box::pin(async move {
            let (min, max) = request
                .port_range
                .map_or((18141, 18144), |r| (r.min, r.max));
            let (tx, rx) = mpsc::unbounded_channel();
            let mut p = self.0.ports.lock().map_err(|_| DataError::Refused)?;
            let span = max.saturating_sub(min).saturating_add(1);
            for i in 0..span {
                let port = min + (p.next.wrapping_add(i)) % span;
                if !p.open.contains_key(&port) {
                    p.next = p.next.wrapping_add(i).wrapping_add(1);
                    p.open.insert(port, tx);
                    return Ok(Box::new(MemListener {
                        net: Arc::clone(&self.0),
                        port,
                        rx,
                    }) as Box<dyn PassiveListener>);
                }
            }
            Err(DataError::Unavailable("no free passive port".into()))
        })
    }
}

pub struct MemTransport {
    pub net: Arc<MemNet>,
    pub persona: Arc<FtpPersona>,
    pub services: Arc<FtpServices>,
    pub env: Arc<TestEnv>,
    tls: net::TlsClient,
    /// The client address the server sees.
    own_ip: &'static str,
}

impl MemTransport {
    /// The engine with `persona` over `fs`; clients come from `own_ip`, and the wall clock
    /// starts at `time` (seconds since the epoch).
    pub fn over(
        persona: FtpPersona,
        fs: Arc<dyn FtpFileSystem>,
        own_ip: &'static str,
        time: u64,
    ) -> Self {
        let net = Arc::new(MemNet::default());
        let tls = Arc::new(LabTls::self_signed());
        let services = FtpServices::new(fs)
            .with_auth_policy(Arc::new(LabAccounts))
            .with_tls(tls.clone())
            .with_data_tls(tls)
            .with_data_channels(Arc::new(MemData(Arc::clone(&net))))
            .with_unix_identities(identities());
        Self {
            net,
            persona: Arc::new(persona),
            services: Arc::new(services),
            env: Arc::new(TestEnv::new(time, 7)),
            tls: net::TlsClient::new(SNI),
            own_ip,
        }
    }

    pub fn client_addr(&self) -> SocketAddr {
        let port = match self.net.ports.lock() {
            Ok(mut p) => {
                p.client_port = p.client_port.wrapping_add(1);
                40_000 + p.client_port % 20_000
            }
            Err(_) => 40_000,
        };
        SocketAddr::new(self.own_ip.parse().expect("address"), port)
    }
}

impl scenario::Transport for MemTransport {
    fn control(&self) -> BoxFuture<'_, std::io::Result<BoxedIo>> {
        Box::pin(async move {
            let (client, server) = tokio::io::duplex(1 << 16);
            let conn = ConnInfo {
                peer: self.client_addr(),
                local: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 21),
                ..ConnInfo::for_test()
            };
            tokio::spawn(serve_connection(
                server,
                conn,
                Arc::clone(&self.persona),
                Arc::clone(&self.services) as Arc<dyn rsh_proto_ftp::FtpHandler>,
                Arc::clone(&self.env) as Arc<dyn rsh_base::Env>,
            ));
            Ok(Box::new(client) as BoxedIo)
        })
    }

    fn data(&self, port: u16) -> BoxFuture<'_, std::io::Result<BoxedIo>> {
        Box::pin(async move {
            let tx = self
                .net
                .ports
                .lock()
                .ok()
                .and_then(|p| p.open.get(&port).cloned());
            let refused = || std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
            let tx = tx.ok_or_else(refused)?;
            let (client, server) = tokio::io::duplex(1 << 16);
            tx.send((server, self.client_addr()))
                .map_err(|_| refused())?;
            Ok(Box::new(client) as BoxedIo)
        })
    }

    fn tls(&self, io: BoxedIo, resume: bool) -> BoxFuture<'_, std::io::Result<BoxedIo>> {
        self.tls.handshake(io, resume)
    }
}
