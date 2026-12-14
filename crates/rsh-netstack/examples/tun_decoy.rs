//! Lab tool: serves one decoy address with a persona on a Linux TUN device, so that real
//! OS-detection tools can be pointed at it.
//!
//! ```text
//! tun_decoy <tun-name> <decoy-ipv4> <persona.yaml> <open-tcp-port>...
//! ```
//!
//! The device is created by this program; the caller configures the host side (address,
//! route) and must hold `CAP_NET_ADMIN`. Every open port serves a fixed banner and closes.
//! Events are printed as JSON lines on standard error.

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::time::Duration;

    use rsh_base::{Env, SystemEnv};
    use rsh_netstack::bridge::{BridgeConfig, NetObserver, NetStack, TunPacketIo};
    use rsh_netstack::surface::{PortSet, PortTable};
    use rsh_netstack::{HostConfig, NetEvent, NetPersona, Stack, StackConfig, Surface};
    use tokio::io::AsyncWriteExt;

    struct Print;
    impl NetObserver for Print {
        fn on_event(&self, e: &NetEvent) {
            if let Ok(line) = serde_json::to_string(e) {
                eprintln!("{line}");
            }
        }
    }

    let args: Vec<String> = std::env::args().collect();
    if args.len() < 5 {
        eprintln!("usage: tun_decoy <tun-name> <decoy-ipv4> <persona.yaml> <open-tcp-port>...");
        std::process::exit(2);
    }
    let addr: Ipv4Addr = args[2].parse()?;
    let text = std::fs::read_to_string(&args[3])?;
    let persona: NetPersona = serde_yaml_ng::with::singleton_map_recursive::deserialize(
        serde_yaml_ng::Deserializer::from_str(&text),
    )?;
    let ports: Vec<u16> = args[4..]
        .iter()
        .map(|p| p.parse())
        .collect::<Result<_, _>>()?;
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let stack = Stack::new(
        StackConfig {
            hosts: vec![HostConfig {
                address: IpAddr::V4(addr),
                persona: Arc::new(persona),
                surface: Surface {
                    tcp: PortTable {
                        open: PortSet::of(&ports),
                        ..PortTable::default()
                    },
                    ..Surface::default()
                },
                uptime_at_origin: Duration::from_secs(4 * 86_400),
            }],
            limits: Default::default(),
        },
        env.clone(),
    )?;
    let dev = TunPacketIo::open(&args[1], 1500, 1024)?;
    let (net, task) = NetStack::spawn(stack, dev, env, Arc::new(Print), BridgeConfig::default());
    for port in ports {
        let mut l = net.listen(port).await?;
        tokio::spawn(async move {
            while let Ok(mut s) = l.accept().await {
                tokio::spawn(async move {
                    let _ = s.write_all(b"220 lab decoy\r\n").await;
                    let _ = s.shutdown().await;
                });
            }
        });
    }
    eprintln!("serving {addr} on {}", args[1]);
    task.await??;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("tun_decoy runs on Linux only");
}
