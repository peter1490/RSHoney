//! The tokio hub runner over real UDP sockets on 127.0.0.1 (ephemeral ports), with a sensor
//! core driven by a small loop: handshake, path probe, delivery both ways, revocation.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::*;
use rsh_base::SystemEnv;
use rsh_edge::event::CollectingObserver;
use rsh_edge::hub::{self, Hub, HubConfig, SensorEntry};
use rsh_edge::keys::PrivateKey;
use rsh_edge::packet::PacketInfo;
use rsh_edge::path::DfMode;
use rsh_edge::sensor::{CaptureOutcome, IoFailure, SensorCore, SensorIo};
use rsh_edge::tunnel::TunnelState;
use tokio::net::UdpSocket;

struct UdpIo<'a> {
    socket: &'a UdpSocket,
    injected: &'a mut Vec<Vec<u8>>,
}

impl SensorIo for UdpIo<'_> {
    fn send_datagram(
        &mut self,
        _n: usize,
        to: SocketAddr,
        d: &[u8],
        _df: Option<DfMode>,
    ) -> Result<(), IoFailure> {
        self.socket
            .try_send_to(d, to)
            .map(|_| ())
            .map_err(|_| IoFailure::WouldBlock)
    }
    fn inject(&mut self, p: &[u8], _i: &PacketInfo) -> Result<(), IoFailure> {
        self.injected.push(p.to_vec());
        Ok(())
    }
}

/// Runs the sensor until `done` holds or the deadline passes.
async fn drive(
    sensor: &mut SensorCore,
    socket: &UdpSocket,
    injected: &mut Vec<Vec<u8>>,
    limit: Duration,
    mut done: impl FnMut(&SensorCore, &[Vec<u8>]) -> bool,
) -> bool {
    let deadline = tokio::time::Instant::now() + limit;
    let mut buf = vec![0u8; 65_536];
    let mut tick = tokio::time::interval(Duration::from_millis(50));
    loop {
        if done(sensor, injected) {
            return true;
        }
        if tokio::time::Instant::now() > deadline {
            return false;
        }
        tokio::select! {
            r = socket.recv_from(&mut buf) => {
                if let Ok((n, from)) = r {
                    let mut io = UdpIo { socket, injected };
                    sensor.on_datagram(0, from, &buf[..n], &mut io);
                }
            }
            _ = tick.tick() => {
                let mut io = UdpIo { socket, injected };
                let _ = sensor.on_tick(&mut io);
            }
        }
    }
}

#[tokio::test]
async fn hub_runner_over_localhost_udp() {
    let env: Arc<SystemEnv> = Arc::new(SystemEnv::new());
    let sensor_key = PrivateKey::generate(&*env);
    let hub_key = PrivateKey::generate(&*env);

    let hub_sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind hub");
    let hub_addr = hub_sock.local_addr().expect("addr");
    let sensor_sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind sensor");

    let h_obs = Arc::new(CollectingObserver::default());
    let hub = Hub::new(
        hub_key.clone(),
        HubConfig {
            sensors: vec![SensorEntry {
                id: "edge-1".to_owned(),
                public_key: sensor_key.public_key(),
                preshared_key_file: None,
            }],
            ..HubConfig::default()
        },
        env.clone(),
        h_obs.clone(),
    )
    .expect("hub");
    let (handle, mut inbound, task) = hub::spawn(hub, hub_sock);

    let mut cfg = sensor_config(&hub_key);
    cfg.farm_nodes[0].endpoint = hub_addr;
    let mut sensor = SensorCore::new(
        cfg,
        sensor_key,
        env.clone(),
        Arc::new(CollectingObserver::default()),
    )
    .expect("sensor");
    let mut injected = Vec::new();
    // tokio's try_send_* report WouldBlock until the reactor has seen the socket writable.
    sensor_sock.writable().await.expect("writable");
    let t0 = std::time::Instant::now();
    sensor.start(&mut UdpIo {
        socket: &sensor_sock,
        injected: &mut injected,
    });
    let up = drive(
        &mut sensor,
        &sensor_sock,
        &mut injected,
        Duration::from_secs(10),
        |s, _| s.nodes()[0].state == TunnelState::Up && s.nodes()[0].path.is_some(),
    )
    .await;
    assert!(up, "tunnel up over localhost: {:?}", sensor.nodes());
    eprintln!("up after {:?}", t0.elapsed());

    let packets: Vec<Vec<u8>> = attacker_packets().into_iter().map(|(_, p)| p).collect();
    for p in &packets {
        let r = sensor.on_capture(
            p,
            &mut UdpIo {
                socket: &sensor_sock,
                injected: &mut injected,
            },
        );
        assert!(matches!(r, CaptureOutcome::Forwarded { .. }), "{r:?}");
    }
    for p in &packets {
        let got = tokio::time::timeout(Duration::from_secs(5), inbound.recv())
            .await
            .expect("delivery in time")
            .expect("hub running");
        assert_eq!(&*got.sensor, "edge-1");
        assert_eq!(&got.packet[..], &p[..]);
    }

    let replies: Vec<Vec<u8>> = packets.iter().map(|p| swap_addresses(p)).collect();
    for r in &replies {
        handle
            .send("edge-1", Bytes::from(r.clone()))
            .expect("queued");
    }
    let n = replies.len();
    let all = drive(
        &mut sensor,
        &sensor_sock,
        &mut injected,
        Duration::from_secs(5),
        |_, inj| inj.len() >= n,
    )
    .await;
    assert!(all, "replies injected: {}/{n}", injected.len());
    assert_eq!(injected, replies);

    let (status, counters, dropped) = handle.status().await.expect("status");
    assert_eq!(status.len(), 1);
    assert!(status[0].alive);
    assert_eq!(counters.delivered, packets.len() as u64);
    assert_eq!(dropped, 0);

    let sent_before = counters.sent;
    assert!(handle.revoke("edge-1").await);
    assert!(
        handle
            .send("edge-1", Bytes::from(replies[0].clone()))
            .is_ok(),
        "queued; refused inside"
    );
    // Captured traffic no longer reaches the farm and nothing comes back.
    let p = &packets[0];
    let _ = sensor.on_capture(
        p,
        &mut UdpIo {
            socket: &sensor_sock,
            injected: &mut injected,
        },
    );
    let before = injected.len();
    drive(
        &mut sensor,
        &sensor_sock,
        &mut injected,
        Duration::from_millis(500),
        |_, _| false,
    )
    .await;
    assert_eq!(injected.len(), before);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), inbound.recv())
            .await
            .is_err()
    );
    let (status, counters, _) = handle.status().await.expect("status");
    assert!(status.is_empty(), "a revoked sensor is forgotten");
    assert_eq!(counters.sent, sent_before);
    assert!(
        counters.unroutable + counters.revoked >= 1,
        "datagrams refused: {counters:?}"
    );

    handle.shutdown().await;
    let r = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("stops")
        .expect("join");
    assert!(r.is_ok());
}
