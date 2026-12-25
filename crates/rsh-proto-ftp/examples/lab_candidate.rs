//! Serves the engine with a captured persona over TCP, the way the lab reference is
//! published, so that `rsh-lab` and real FTP clients can be pointed at it. The default is
//! vsftpd 3.0.5; `--fixtures captured-proftpd-1.3.8c` serves ProFTPD (writable tree):
//!
//! ```text
//! cargo run --example lab_candidate -- --fixtures captured-proftpd-1.3.8c \
//!     --listen 127.0.0.1:18290 --passive 18291-18294 --peer-ip 10.231.29.2
//! ```
//!
//! ```text
//! cargo run --example lab_candidate -- --listen 127.0.0.1:18140 --passive 18141-18144 \
//!     --cert lab/out/certs/northwind/ftp/cert.pem --key lab/out/certs/northwind/ftp/key.pem
//! ```
//!
//! Run it only while the reference is down (same ports). Every client is presented to the
//! engine as the lab gateway (10.231.9.2), as the reference sees it; passive listeners bind on
//! 127.0.0.1 within the range. Active mode is refused (the engine never dials out).

#[path = "../tests/parity/engine.rs"]
mod engine;
#[path = "../tests/parity/net.rs"]
mod net;
#[path = "../tests/parity/scenario.rs"]
mod scenario;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};

use rsh_base::{BoxFuture, BoxedIo, ConnInfo, SystemEnv};
use rsh_proto_ftp::{
    DataChannelProvider, DataError, FtpFileSystem, FtpServices, MemoryFs, OverlayFs, OverlayLimits,
    PassiveListener, PassiveRequest, serve_connection,
};
use tokio::net::TcpListener;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

struct TcpListenerBox(TcpListener);

impl PassiveListener for TcpListenerBox {
    fn local_addr(&self) -> SocketAddr {
        self.0
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
    }

    fn accept<'a>(&'a mut self) -> BoxFuture<'a, Result<(BoxedIo, SocketAddr), DataError>> {
        Box::pin(async move {
            let (s, a) = self
                .0
                .accept()
                .await
                .map_err(|e| DataError::Io(e.to_string()))?;
            let _ = s.set_nodelay(true);
            Ok((Box::new(s) as BoxedIo, a))
        })
    }
}

/// Passive listeners on 127.0.0.1 within a port range, tried round-robin.
struct RangePassive {
    min: u16,
    max: u16,
    next: AtomicU16,
}

impl DataChannelProvider for RangePassive {
    fn open_passive<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _request: PassiveRequest,
    ) -> BoxFuture<'a, Result<Box<dyn PassiveListener>, DataError>> {
        Box::pin(async move {
            let span = self.max.saturating_sub(self.min).saturating_add(1);
            for _ in 0..span {
                let i = self.next.fetch_add(1, Ordering::Relaxed) % span;
                let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), self.min + i);
                if let Ok(l) = TcpListener::bind(addr).await {
                    return Ok(Box::new(TcpListenerBox(l)) as Box<dyn PassiveListener>);
                }
            }
            Err(DataError::Unavailable("no free passive port".into()))
        })
    }
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let listen: SocketAddr = arg(&args, "--listen")
        .unwrap_or_else(|| "127.0.0.1:18140".into())
        .parse()
        .expect("--listen HOST:PORT");
    let (min, max) = arg(&args, "--passive")
        .unwrap_or_else(|| "18141-18144".into())
        .split_once('-')
        .map(|(a, b)| (a.parse().expect("port"), b.parse().expect("port")))
        .expect("--passive MIN-MAX");
    let peer_ip: IpAddr = arg(&args, "--peer-ip")
        .unwrap_or_else(|| engine::OWN_IP.into())
        .parse()
        .expect("--peer-ip");
    let tls = match (arg(&args, "--cert"), arg(&args, "--key")) {
        (Some(c), Some(k)) => {
            engine::LabTls::from_pem(c.as_ref(), k.as_ref()).expect("certificate and key")
        }
        _ => engine::LabTls::self_signed(),
    };
    let tls = Arc::new(tls);
    // `--writable`: the reference with `write_enable=YES` (persona-writable.yaml).
    let writable = args.iter().any(|a| a == "--writable");
    // `--fixtures NAME`: persona.yaml and fs.yaml of another directory of tests/fixtures,
    // over a writable tree.
    let other = arg(&args, "--fixtures").map(|n| engine::fixtures(&n));
    let fs: Arc<dyn FtpFileSystem> = if let Some(dir) = &other {
        let base = MemoryFs::from_seed(&engine::seed_at(&dir.join("fs.yaml"))).expect("seed");
        Arc::new(OverlayFs::new(Arc::new(base), OverlayLimits::default()))
    } else if writable {
        let base = MemoryFs::from_seed(&engine::writable_seed()).expect("seed builds");
        Arc::new(OverlayFs::new(Arc::new(base), OverlayLimits::default()))
    } else {
        Arc::new(MemoryFs::from_seed(&engine::seed()).expect("seed builds"))
    };
    let services = Arc::new(
        FtpServices::new(fs)
            .with_auth_policy(Arc::new(engine::LabAccounts))
            .with_tls(tls.clone())
            .with_data_tls(tls)
            .with_data_channels(Arc::new(RangePassive {
                min,
                max,
                next: AtomicU16::new(0),
            }))
            .with_unix_identities(engine::identities()),
    );
    let persona = Arc::new(match &other {
        Some(dir) => engine::persona_at(&dir.join("persona.yaml")),
        None => engine::persona_file(if writable {
            "persona-writable.yaml"
        } else {
            "persona.yaml"
        }),
    });
    let env = Arc::new(SystemEnv::new());
    let listener = TcpListener::bind(listen).await.expect("bind");
    eprintln!("serving on {listen}, passive {min}-{max}, clients seen as {peer_ip}");
    loop {
        let Ok((sock, peer)) = listener.accept().await else {
            continue;
        };
        let _ = sock.set_nodelay(true);
        // Kept to reset the connection where the imitated server's close would.
        let handle = socket2::SockRef::from(&sock).try_clone().ok();
        let conn = ConnInfo {
            peer: SocketAddr::new(peer_ip, peer.port()),
            local: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 21),
            ..ConnInfo::for_test()
        };
        let persona = Arc::clone(&persona);
        let services = Arc::clone(&services) as Arc<dyn rsh_proto_ftp::FtpHandler>;
        let env = Arc::clone(&env) as Arc<dyn rsh_base::Env>;
        tokio::spawn(async move {
            let summary = serve_connection(sock, conn, persona, services, env).await;
            if let Some(h) = handle
                && summary.is_ok_and(|s| s.reset_connection)
            {
                let _ = h.set_linger(Some(std::time::Duration::ZERO));
            }
        });
    }
}
