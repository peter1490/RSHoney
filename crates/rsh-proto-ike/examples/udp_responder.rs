//! Runs the IKE responder on UDP with a persona file, printing every event as a JSON line.
//!
//! ```text
//! cargo run --example udp_responder -- tests/fixtures/illustrative-gateway-a.yaml \
//!     [IKE_ADDR (default 127.0.0.1:0)] [NATT_ADDR (default 127.0.0.1:0)]
//! ```
//!
//! Every authentication attempt is rejected (`rsh_base::RejectAll`). Stop with Ctrl-C.

#[path = "support/driver.rs"]
mod driver;

use std::net::SocketAddr;
use std::sync::Arc;

use rsh_base::{Env, RejectAll, SystemEnv};
use rsh_proto_ike::{IkeEvent, IkeObserver, IkePersona, Limits, Responder, ResponderConfig};

struct JsonLines;

impl IkeObserver for JsonLines {
    fn on_event(&self, event: &IkeEvent) {
        if let Ok(line) = serde_json::to_string(event) {
            println!("{line}");
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let path = args
        .next()
        .ok_or("usage: udp_responder PERSONA.yaml [IKE_ADDR] [NATT_ADDR]")?;
    let ike_addr: SocketAddr = args.next().as_deref().unwrap_or("127.0.0.1:0").parse()?;
    let natt_addr: SocketAddr = args.next().as_deref().unwrap_or("127.0.0.1:0").parse()?;
    let persona: IkePersona = serde_yaml_ng::from_str(&std::fs::read_to_string(path)?)?;
    let (ike, natt) = driver::bind(ike_addr, natt_addr).await?;
    eprintln!(
        "IKE on {}, NAT traversal on {}",
        ike.local_addr()?,
        natt.local_addr()?
    );
    let config = ResponderConfig {
        decoy_id: "example".into(),
        nat_t_ports: vec![natt.local_addr()?.port()],
        limits: Limits::default(),
        vendor_ids: Default::default(),
    };
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let auth = Arc::new(RejectAll);
    let responder = Responder::new(
        Arc::new(persona),
        config,
        Arc::clone(&env),
        auth.clone(),
        Arc::new(JsonLines),
    )?;
    let shutdown = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let responder = driver::run(responder, auth, env, ike, natt, shutdown).await?;
    eprintln!("{:?}", responder.counters());
    Ok(())
}
