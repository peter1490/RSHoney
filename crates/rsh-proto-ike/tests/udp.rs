//! The reference UDP driver against real loopback sockets (ephemeral ports).

mod support;

#[path = "../examples/support/driver.rs"]
mod driver;

use std::sync::Arc;
use std::time::Duration;

use rsh_base::{Env, RejectAll, SystemEnv};
use rsh_proto_ike::{CollectingObserver, IkeEvent, Limits, Responder, ResponderConfig};
use support::*;
use tokio::net::UdpSocket;

#[tokio::test]
async fn loopback_exchange_through_the_driver() {
    let (ike, natt) = driver::bind(addr("127.0.0.1:0"), addr("127.0.0.1:0"))
        .await
        .unwrap();
    let ike_addr = ike.local_addr().unwrap();
    let natt_addr = natt.local_addr().unwrap();
    let config = ResponderConfig {
        decoy_id: "udp-test".into(),
        nat_t_ports: vec![natt_addr.port()],
        limits: Limits::default(),
        vendor_ids: vendor_table(),
    };
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let obs = Arc::new(CollectingObserver::new());
    let responder = Responder::new(
        Arc::new(persona("gateway-a")),
        config,
        Arc::clone(&env),
        Arc::new(RejectAll),
        obs.clone(),
    )
    .unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(driver::run(
        responder,
        Arc::new(RejectAll),
        env,
        ike,
        natt,
        async move {
            let _ = stop_rx.await;
        },
    ));

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = vec![0u8; 65_535];
    let mut recv = async |client: &UdpSocket| {
        let (n, from) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buf))
            .await
            .expect("answer in time")
            .unwrap();
        (buf[..n].to_vec(), from)
    };

    // IKE_SA_INIT on the IKE port.
    let mut c = V2Client::new(1, v2_sa(vec![v2_cbc_proposal(19)]), 19);
    client.send_to(&c.sa_init(), ike_addr).await.unwrap();
    let (r, from) = recv(&client).await;
    assert_eq!(from, ike_addr);
    let mut s = c.session(&r);

    // IKE_AUTH floats to the NAT-traversal port; the policy rejects; the refusal comes back
    // from that port with the non-ESP marker.
    let mut wire = vec![0, 0, 0, 0];
    wire.extend(s.sealed(
        35,
        s.auth_payloads(
            &V2Session::idi(3, b"alice@example.test"),
            b"illustrative-a-v2-key",
        ),
    ));
    client.send_to(&wire, natt_addr).await.unwrap();
    let (r, from) = recv(&client).await;
    assert_eq!(from, natt_addr);
    assert_eq!(&r[..4], &[0, 0, 0, 0]);
    let (_, payloads) = s.open(&r[4..]);
    assert_eq!(notify_types(&payloads), vec![24]);

    let _ = stop_tx.send(());
    let responder = task.await.unwrap().unwrap();
    assert_eq!(responder.state_sizes().half_open, 0);
    let events = obs.take();
    assert!(events.iter().any(|e| matches!(
        e,
        IkeEvent::Credential(c) if c.matches_persona_key == Some(true)
    )));
}
