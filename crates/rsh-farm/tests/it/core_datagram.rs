//! The node's datagram core: the timer hook and its guard (no reflection, bounded
//! amplification), separate budgets per surface (a flood on one surface leaves the others
//! answering), bounded memory, aggregation of the node's own events and the shutdown hook.

use crate::common;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::*;
use parking_lot::Mutex;
use rsh_base::{BoxFuture, BoxedIo, Transport};
use rsh_core::fleet::Surface;
use rsh_farm::NodeConfig;
use rsh_farm::frontend::Endpoint;
use rsh_farm::frontend::channel::ChannelFrontend;
use rsh_farm::services::{
    DatagramIn, DatagramOut, DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd,
    TickCtx,
};
use tokio::io::AsyncWriteExt;

/// A datagram service whose replies repeat the payload `factor` times after `delay`, and
/// whose timer returns what the test queued.
#[derive(Default)]
pub(crate) struct TickService {
    factor: usize,
    delay: Duration,
    instances: Mutex<HashMap<u16, Arc<TickInstance>>>,
    shutdowns: Arc<AtomicUsize>,
}

pub(crate) struct TickInstance {
    factor: usize,
    delay: Duration,
    pub(crate) queued: Mutex<Vec<DatagramOut>>,
    ticks: AtomicUsize,
    shutdowns: Arc<AtomicUsize>,
}

impl TickService {
    pub(crate) fn instance(&self, port: u16) -> Arc<TickInstance> {
        self.instances
            .lock()
            .get(&port)
            .cloned()
            .unwrap_or_else(|| panic!("no instance on {port}"))
    }
}

impl Service for TickService {
    fn name(&self) -> &'static str {
        "tick-test"
    }
    fn protocols(&self) -> &'static [&'static str] {
        &["tick-test"]
    }
    fn transports(&self) -> &'static [Transport] {
        &[Transport::Udp]
    }
    fn build(&self, ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        let i = Arc::new(TickInstance {
            factor: self.factor.max(1),
            delay: self.delay,
            queued: Mutex::new(Vec::new()),
            ticks: AtomicUsize::new(0),
            shutdowns: self.shutdowns.clone(),
        });
        self.instances.lock().insert(ctx.surface.port, i.clone());
        Ok(i)
    }
}

impl ServiceInstance for TickInstance {
    fn profile(&self) -> Option<String> {
        None
    }
    fn serve(self: Arc<Self>, _io: BoxedIo, _ctx: SessionCtx) -> BoxFuture<'static, SessionEnd> {
        Box::pin(async { SessionEnd::reason("unsupported") })
    }
    fn datagram(
        self: Arc<Self>,
        d: DatagramIn,
        _ctx: SessionCtx,
    ) -> BoxFuture<'static, Vec<Bytes>> {
        Box::pin(async move {
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            vec![Bytes::from(d.payload.repeat(self.factor))]
        })
    }
    fn wants_tick(&self) -> bool {
        true
    }
    fn tick(
        self: Arc<Self>,
        _now: Duration,
        _ctx: TickCtx,
    ) -> BoxFuture<'static, Vec<DatagramOut>> {
        self.ticks.fetch_add(1, Ordering::SeqCst);
        let outs = std::mem::take(&mut *self.queued.lock());
        Box::pin(async move { outs })
    }
    fn shutdown(self: Arc<Self>, _ctx: TickCtx) -> BoxFuture<'static, ()> {
        self.shutdowns.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {})
    }
}

pub(crate) fn udp(port: u16) -> Surface {
    Surface {
        port,
        transport: Transport::Udp,
        protocol: "tick-test".into(),
        tls: None,
    }
}

fn http(port: u16) -> Surface {
    Surface {
        port,
        transport: Transport::Tcp,
        protocol: "http".into(),
        tls: None,
    }
}

pub(crate) fn peer(a: u8, b: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, a, b)), port)
}

fn bytes_to(replies: &[(SocketAddr, Bytes)], to: SocketAddr) -> usize {
    replies
        .iter()
        .filter(|(p, _)| *p == to)
        .map(|(_, b)| b.len())
        .sum()
}

async fn ticks_pass(i: &TickInstance, n: usize) {
    let start = i.ticks.load(Ordering::SeqCst);
    eventually("ticks", || i.ticks.load(Ordering::SeqCst) >= start + n).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unsolicited_sends_only_reach_recent_peers_within_the_ratio() {
    let front = Arc::new(ChannelFrontend::new(256));
    let svc = Arc::new(TickService {
        factor: 3,
        ..TickService::default()
    });
    let mut farm = Farm::start(FarmOpts {
        frontend: Some(front.clone()),
        services: vec![svc.clone()],
        configure: Some(Box::new(|c: &mut NodeConfig, _| {
            let d = &mut c.limits.datagram;
            d.tick_interval_ms = 20;
            d.peer_window_ms = 600;
            d.amplification_ratio = 2.0;
            d.amplification_allowance_bytes = 100;
        })),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![f.decoy_with(&f.decoy, DECOY_IP, vec![udp(7001), udp(7002)])]
        })),
        ..FarmOpts::default()
    })
    .await;
    let e1 = Endpoint::udp(decoy_addr(DECOY_IP, 7001));
    let l1 = e1.addr;
    let l2 = decoy_addr(DECOY_IP, 7002);
    let i1 = svc.instance(7001);
    let i2 = svc.instance(7002);
    let a = peer(100, 1, 4000);
    let never = peer(100, 2, 4000);

    // A sends 20 bytes; the 60-byte reply fits (allowance 100 + 2 × 20 = 140).
    assert!(front.datagram(a, e1, Bytes::from(vec![7u8; 20])).await);
    eventually("reply", || {
        metric_value(&farm.node().metrics_text(), "datagram_replies_sent") >= 1
    })
    .await;
    assert_eq!(bytes_to(&front.replies().take(), a), 60);

    // Timer sends: to A from 7001 (allowed, 40 bytes: 100 of 140 spent); to a peer that
    // never sent (refused); to A from the other instance's address (refused: A never
    // sent there); to A from 7001 again, over the ratio (refused).
    let before = farm.node().metrics_text();
    i1.queued.lock().extend([
        DatagramOut {
            peer: a,
            local: l1,
            bytes: Bytes::from(vec![1u8; 40]),
        },
        DatagramOut {
            peer: never,
            local: l1,
            bytes: Bytes::from(vec![2u8; 10]),
        },
        DatagramOut {
            peer: a,
            local: l2,
            bytes: Bytes::from(vec![3u8; 10]),
        },
        DatagramOut {
            peer: SocketAddr::new(a.ip(), 4001),
            local: l1,
            bytes: Bytes::from(vec![4u8; 10]),
        },
        DatagramOut {
            peer: a,
            local: l1,
            bytes: Bytes::from(vec![5u8; 41]),
        },
    ]);
    i2.queued.lock().push(DatagramOut {
        peer: a,
        local: l2,
        bytes: Bytes::from(vec![6u8; 10]),
    });
    ticks_pass(&i1, 2).await;
    ticks_pass(&i2, 2).await;
    let sent = front.replies().take();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].0, a);
    assert_eq!(sent[0].1.as_ref(), &[1u8; 40][..]);
    let m = farm.node().metrics_text();
    let delta = |name: &str| metric_value(&m, name) - metric_value(&before, name);
    assert_eq!(delta("unsolicited_sent"), 1, "{m}");
    assert_eq!(delta("unsolicited_refused"), 4, "{m}");
    assert_eq!(delta("datagram_amplification_refused"), 1, "{m}");

    // Replies obey the same ratio: 140 allowed, 100 spent; a 10-byte datagram earns 20 and
    // its 30-byte reply makes 130 ≤ 160 (sent); a 40-byte one earns 80 but its 120-byte
    // reply would make 250 > 240 (refused).
    assert!(front.datagram(a, e1, Bytes::from(vec![8u8; 10])).await);
    eventually("second reply", || {
        metric_value(&farm.node().metrics_text(), "datagram_replies_sent") >= 2
    })
    .await;
    assert!(front.datagram(a, e1, Bytes::from(vec![9u8; 40])).await);
    eventually("refused reply", || {
        metric_value(
            &farm.node().metrics_text(),
            "datagram_amplification_refused",
        ) >= 2
    })
    .await;
    let r = front.replies().take();
    assert_eq!(bytes_to(&r, a), 30, "{r:?}");

    // After the window, the peer is forgotten: a timer send to it is refused.
    tokio::time::sleep(Duration::from_millis(700)).await;
    i1.queued.lock().push(DatagramOut {
        peer: a,
        local: l1,
        bytes: Bytes::from(vec![1u8; 1]),
    });
    ticks_pass(&i1, 2).await;
    assert!(front.replies().take().is_empty());

    // A new decoy version (one surface fewer) replaces both instances: each old one gets its
    // shutdown hook once; the new one gets its own at stop.
    let d = farm
        .fleet
        .decoy_with(&farm.fleet.decoy, DECOY_IP, vec![udp(7001)]);
    farm.apply(vec![d]).await;
    eventually("shutdown hooks of the replaced instances", || {
        svc.shutdowns.load(Ordering::SeqCst) == 2
    })
    .await;
    farm.stop().await;
    assert_eq!(
        svc.shutdowns.load(Ordering::SeqCst),
        3,
        "the remaining one at stop"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_on_one_surface_leaves_the_others_answering() {
    let front = Arc::new(ChannelFrontend::new(4096));
    let svc = Arc::new(TickService {
        factor: 1,
        delay: Duration::from_millis(30),
        ..TickService::default()
    });
    let mut farm = Farm::start(FarmOpts {
        frontend: Some(front.clone()),
        services: vec![svc.clone()],
        configure: Some(Box::new(|c: &mut NodeConfig, _| {
            c.limits.max_sessions_per_source = 10_000;
            c.limits.max_sessions_per_decoy = 64;
            c.limits.max_sessions_per_surface = 16;
            c.limits.max_datagrams_in_flight = 64;
            let d = &mut c.limits.datagram;
            d.tick_interval_ms = 20;
            d.max_in_flight_per_surface = 8;
            d.max_peers = 256;
            d.events.max_sources = 32;
            d.events.full_per_source = 2;
            d.events.burst = 20;
            d.events.per_sec = 5;
            d.events.window_ms = 60_000;
        })),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![f.decoy_with(
                &f.decoy,
                DECOY_IP,
                vec![http(80), http(8080), udp(7001), udp(7002)],
            )]
        })),
        ..FarmOpts::default()
    })
    .await;
    let flood_udp = Endpoint::udp(decoy_addr(DECOY_IP, 7001));
    let other_udp = Endpoint::udp(decoy_addr(DECOY_IP, 7002));
    let flood_tcp = Endpoint::tcp(decoy_addr(DECOY_IP, 80));
    let other_tcp = Endpoint::tcp(decoy_addr(DECOY_IP, 8080));
    let started = Instant::now();

    // Half-open streams on tcp/80: connections that never send anything.
    let mut held = Vec::new();
    for i in 0..200u16 {
        if let Some(s) = front
            .connect(peer(1, (i % 250) as u8, 10_000 + i), flood_tcp, 1024)
            .await
        {
            held.push(s);
        }
    }
    // Spoofed datagrams on udp/7001 (a slow surface), from 2000 sources.
    let flooder = {
        let front = front.clone();
        tokio::spawn(async move {
            for i in 0..2000u32 {
                let ip = Ipv4Addr::from(u32::from(Ipv4Addr::new(10, 1, 0, 0)) + i);
                let p = SocketAddr::new(IpAddr::V4(ip), 5000);
                front
                    .datagram(p, flood_udp, Bytes::from_static(b"flood"))
                    .await;
                if i % 200 == 199 {
                    tokio::task::yield_now().await;
                }
            }
        })
    };

    // Meanwhile the decoy's other surfaces answer.
    let probe = peer(200, 1, 6000);
    for round in 0..5u8 {
        assert!(
            front
                .datagram(probe, other_udp, Bytes::from(vec![round; 4]))
                .await
        );
        let mut s = front
            .connect(peer(200, 2, 7000 + u16::from(round)), other_tcp, 64 * 1024)
            .await
            .unwrap_or_else(|| panic!("tcp/8080 refused"));
        s.write_all(&get_request("/favicon.ico"))
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let answer = tokio::time::timeout(Duration::from_secs(10), read_response(&mut s))
            .await
            .unwrap_or_else(|_| panic!("tcp/8080 did not answer during the flood"));
        assert_eq!(answer, golden("favicon.http"));
    }
    let mut to_probe = 0usize;
    let deadline = Instant::now() + Duration::from_secs(10);
    while to_probe < 5 && Instant::now() < deadline {
        to_probe += front
            .replies()
            .take()
            .iter()
            .filter(|(p, _)| *p == probe)
            .count();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(to_probe, 5, "udp/7002 starved by the flood on udp/7001");
    let _ = flooder.await;

    // Budgets: the half-open flood was cut at the surface cap, the datagram flood at the
    // surface's in-flight cap; memory stays within the configured bounds.
    let m = farm.node().metrics_text();
    assert!(metric_value(&m, "refused_per_surface") > 0, "{m}");
    assert!(metric_value(&m, "refused_datagram_surface") > 0, "{m}");
    let (guard, telemetry) = farm.node().datagram_state();
    assert!(guard.peers <= 256, "{guard:?}");
    assert!(telemetry.windows <= 32, "{telemetry:?}");
    assert!(
        farm.node().active_sessions() <= 16 + 64 + 8,
        "sessions bounded"
    );
    drop(held);

    // The node's own connection events stay within the aggregation budget; the rest is in
    // aggregate summaries, published at the latest when the node stops.
    farm.stop().await;
    let elapsed = started.elapsed().as_secs_f64();
    let events = farm.event_values();
    let udp_conn: Vec<_> = of_dataset(&events, "rshoney.connection")
        .into_iter()
        .filter(|e| {
            e.pointer("/rshoney/connection/engine")
                .and_then(|v| v.as_str())
                == Some("tick-test")
        })
        .collect();
    let full = udp_conn
        .iter()
        .filter(|e| {
            e.pointer("/rshoney/connection/phase")
                .and_then(|v| v.as_str())
                == Some("open")
        })
        .count();
    assert!(
        (full as f64) <= 20.0 + 5.0 * (elapsed + 1.0) + 2.0,
        "{full} datagram sessions with events of their own in {elapsed:.1} s"
    );
    let aggregates: Vec<_> = udp_conn
        .iter()
        .filter(|e| e.pointer("/rshoney/connection/aggregate").is_some())
        .collect();
    assert!(
        !aggregates.is_empty(),
        "aggregate summaries published at stop"
    );
    let covered: u64 = aggregates
        .iter()
        .filter_map(|e| {
            e.pointer("/rshoney/connection/aggregate/datagrams")?
                .as_u64()
        })
        .sum();
    assert!(covered > 0);
    assert_events_valid(&events);
    assert_eq!(svc.shutdowns.load(Ordering::SeqCst), 2);
}
