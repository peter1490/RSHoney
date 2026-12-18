//! Visibility of what the node did not handle: events a service dropped (counted, reported
//! by a few `events_dropped` events, never one per drop) and sessions or datagrams refused by
//! a budget (counted, reported once per source and window plus a summary).

use crate::common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::*;
use rsh_base::{BoxFuture, BoxedIo, Transport};
use rsh_core::event::{AnomalyDetail, Payload};
use rsh_core::fleet::Surface;
use rsh_farm::NodeConfig;
use rsh_farm::frontend::Endpoint;
use rsh_farm::frontend::channel::ChannelFrontend;
use rsh_farm::services::{
    DatagramIn, DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd,
};

/// A stream service that drops events, and a slow datagram service.
struct TestService;

struct TestInstance;

impl Service for TestService {
    fn name(&self) -> &'static str {
        "visibility-test"
    }
    fn protocols(&self) -> &'static [&'static str] {
        &["visibility-test"]
    }
    fn transports(&self) -> &'static [Transport] {
        &[Transport::Tcp, Transport::Udp]
    }
    fn build(&self, _ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        Ok(Arc::new(TestInstance))
    }
}

impl ServiceInstance for TestInstance {
    fn profile(&self) -> Option<String> {
        None
    }
    fn serve(self: Arc<Self>, _io: BoxedIo, ctx: SessionCtx) -> BoxFuture<'static, SessionEnd> {
        Box::pin(async move {
            for _ in 0..300 {
                ctx.emitter.event_dropped("test-queue");
            }
            let e = ctx.emitter.event(Payload::Anomaly(AnomalyDetail {
                protocol: Some("visibility-test".into()),
                code: Some("marker".into()),
                ..AnomalyDetail::default()
            }));
            ctx.emitter.emit(e).await;
            for _ in 0..200 {
                ctx.emitter.event_dropped("test-queue");
            }
            SessionEnd::reason("done")
        })
    }
    fn datagram(
        self: Arc<Self>,
        d: DatagramIn,
        _ctx: SessionCtx,
    ) -> BoxFuture<'static, Vec<Bytes>> {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            vec![d.payload]
        })
    }
}

fn surface(port: u16, transport: Transport, protocol: &str) -> Surface {
    Surface {
        port,
        transport,
        protocol: protocol.into(),
        tls: None,
    }
}

fn peer(a: u8, b: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, a, b)), port)
}

fn anomalies<'a>(events: &'a [serde_json::Value], code: &str) -> Vec<&'a serde_json::Value> {
    of_dataset(events, "rshoney.anomaly")
        .into_iter()
        .filter(|e| e.pointer("/rshoney/anomaly/code").and_then(|v| v.as_str()) == Some(code))
        .collect()
}

fn num(e: &serde_json::Value, key: &str) -> u64 {
    e.pointer(&format!("/rshoney/anomaly/{key}"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_else(|| panic!("no {key} in {e}"))
}

fn source_ip(e: &serde_json::Value) -> String {
    e.pointer("/source/ip")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_owned()
}

async fn start(front: &Arc<ChannelFrontend>) -> Farm {
    Farm::start(FarmOpts {
        frontend: Some(front.clone()),
        services: vec![Arc::new(TestService)],
        configure: Some(Box::new(|c: &mut NodeConfig, _| {
            c.limits.max_sessions_per_source = 1;
            c.limits.datagram.tick_interval_ms = 20;
            c.limits.datagram.max_in_flight_per_source = 1;
            c.limits.refusal_events.window_ms = 400;
            c.limits.refusal_events.burst = 50;
        })),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![f.decoy_with(
                &f.decoy,
                DECOY_IP,
                vec![
                    surface(80, Transport::Tcp, "http"),
                    surface(9000, Transport::Tcp, "visibility-test"),
                    surface(9001, Transport::Udp, "visibility-test"),
                ],
            )]
        })),
        ..FarmOpts::default()
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropped_service_events_are_counted_and_reported_in_a_few_events() {
    let front = Arc::new(ChannelFrontend::new(64));
    let mut farm = start(&front).await;
    let s = front
        .connect(
            peer(1, 1, 4000),
            Endpoint::tcp(decoy_addr(DECOY_IP, 9000)),
            1024,
        )
        .await;
    assert!(s.is_some());
    farm.wait_summaries(1).await;
    let m = farm.node().metrics_text();
    assert_eq!(metric_value(&m, "service_events_dropped"), 500, "{m}");
    farm.stop().await;
    let events = farm.event_values();
    assert_events_valid(&events);
    let reports = anomalies(&events, "events_dropped");
    // One report with the next event (300), one when the session ended (200).
    assert_eq!(reports.len(), 2, "{reports:?}");
    assert_eq!(reports.iter().map(|e| num(e, "dropped")).sum::<u64>(), 500);
    assert_eq!(num(reports[0], "dropped"), 300);
    assert!(reports.iter().all(
        |e| e.pointer("/rshoney/anomaly/queue").and_then(|v| v.as_str()) == Some("test-queue")
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn budget_refusals_are_reported_once_per_source_and_window() {
    let front = Arc::new(ChannelFrontend::new(1024));
    let mut farm = start(&front).await;
    let http = Endpoint::tcp(decoy_addr(DECOY_IP, 80));
    let udp = Endpoint::udp(decoy_addr(DECOY_IP, 9001));
    let a = peer(2, 1, 0);
    let b = peer(2, 2, 5000);

    // Source A holds its one session (half-open HTTP) and tries 30 more: all refused.
    let held = front
        .connect(SocketAddr::new(a.ip(), 4000), http, 1024)
        .await;
    assert!(held.is_some());
    eventually("held session started", || {
        metric_value(&farm.node().metrics_text(), "sessions_started") >= 1
    })
    .await;
    for i in 0..30u16 {
        let _ = front
            .connect(SocketAddr::new(a.ip(), 4001 + i), http, 1024)
            .await;
    }
    // Source B floods the slow datagram surface: one in flight, the rest refused.
    for i in 0..50u8 {
        front.datagram(b, udp, Bytes::from(vec![i; 8])).await;
    }
    eventually("refusals counted", || {
        let m = farm.node().metrics_text();
        metric_value(&m, "refused_per_source") >= 30
            && metric_value(&m, "refused_datagram_source") >= 40
    })
    .await;
    // The windows end; their summaries follow on the next timer pass.
    tokio::time::sleep(Duration::from_millis(700)).await;
    let m = farm.node().metrics_text();
    let refused_a = metric_value(&m, "refused_per_source");
    let refused_b = metric_value(&m, "refused_datagram_source");
    let reported = metric_value(&m, "budget_refusal_events");
    drop(held);
    farm.stop().await;

    let events = farm.event_values();
    assert_events_valid(&events);
    let refusals = anomalies(&events, "budget_refused");
    let of = |ip: IpAddr| -> Vec<&serde_json::Value> {
        refusals
            .iter()
            .copied()
            .filter(|e| source_ip(e) == ip.to_string())
            .collect()
    };
    for (ip, budget, total) in [
        (a.ip(), "sessions_per_source", refused_a),
        (b.ip(), "datagrams_per_source", refused_b),
    ] {
        let mine = of(ip);
        assert_eq!(mine.len(), 2, "first refusal and summary only: {mine:?}");
        let first = mine
            .iter()
            .find(|e| e.pointer("/rshoney/anomaly/summary") == Some(&serde_json::json!(false)))
            .unwrap_or_else(|| panic!("no first-refusal event"));
        assert_eq!(num(first, "refused"), 1);
        let summary = mine
            .iter()
            .find(|e| e.pointer("/rshoney/anomaly/summary") == Some(&serde_json::json!(true)))
            .unwrap_or_else(|| panic!("no summary"));
        assert_eq!(num(summary, "refused"), total);
        assert_eq!(
            summary
                .pointer("/rshoney/anomaly/budget")
                .and_then(|v| v.as_str()),
            Some(budget)
        );
    }
    assert_eq!(reported, refusals.len() as u64);
}
