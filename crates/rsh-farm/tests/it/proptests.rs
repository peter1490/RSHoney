//! Arbitrary bytes to every listener (clear HTTP, TLS, and a datagram service) through the
//! in-memory frontend: nothing panics, every session ends, and every session has a summary
//! event that validates.

use crate::common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use bytes::Bytes;
use common::*;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestCaseError, TestRunner};
use rsh_base::{BoxFuture, BoxedIo, Transport};
use rsh_core::fleet::Surface;
use rsh_farm::NodeConfig;
use rsh_farm::frontend::Endpoint;
use rsh_farm::frontend::channel::ChannelFrontend;
use rsh_farm::services::{
    DatagramIn, DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A datagram service answering with the payload's length (for the datagram path).
struct LenService;
struct LenInstance;

impl Service for LenService {
    fn name(&self) -> &'static str {
        "len-test"
    }
    fn protocols(&self) -> &'static [&'static str] {
        &["len-test"]
    }
    fn transports(&self) -> &'static [Transport] {
        &[Transport::Udp]
    }
    fn build(&self, _ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        Ok(Arc::new(LenInstance))
    }
}

impl ServiceInstance for LenInstance {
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
        Box::pin(async move { vec![Bytes::from((d.payload.len() as u32).to_be_bytes().to_vec())] })
    }
}

fn input() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        prop::collection::vec(any::<u8>(), 0..2048),
        // Near-HTTP: a request line and headers, then arbitrary bytes.
        (
            prop::sample::select(vec![
                "GET / HTTP/1.1\r\n",
                "POST /api/login HTTP/1.1\r\nContent-Length: 40\r\n",
                "GET /favicon.ico HTTP/1.1\r\nHost: gw.example.test\r\n\r\n",
                "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
                "GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
                "GET / HTTP/1.1\r\nAuthorization: NTLM TlRMTVNTUAABAAAA\r\n\r\n",
                "GET / HTTP/1.1\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n",
            ]),
            prop::collection::vec(any::<u8>(), 0..512),
        )
            .prop_map(|(head, tail)| {
                let mut v = head.as_bytes().to_vec();
                v.extend(tail);
                v
            }),
        // Near-TLS: a handshake record header, then arbitrary bytes.
        prop::collection::vec(any::<u8>(), 0..1024).prop_map(|tail| {
            let mut v = vec![
                0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03,
            ];
            v.extend(tail);
            v
        }),
    ]
}

#[test]
fn arbitrary_bytes_end_every_session_with_a_summary() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let front = Arc::new(ChannelFrontend::new(64));
    let farm = rt.block_on(Farm::start(FarmOpts {
        frontend: Some(front.clone()),
        services: vec![Arc::new(LenService)],
        configure: Some(Box::new(|c: &mut NodeConfig, _| {
            c.limits.max_session_ms = 5_000;
        })),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![f.decoy_with(
                &f.decoy,
                DECOY_IP,
                vec![
                    Fleet::surface_http(),
                    Fleet::surface_https(),
                    Surface {
                        port: 9999,
                        transport: Transport::Udp,
                        protocol: "len-test".into(),
                        tls: None,
                    },
                ],
            )]
        })),
        ..FarmOpts::default()
    }));
    let endpoints = [
        Endpoint::tcp(decoy_addr(DECOY_IP, 80)),
        Endpoint::tcp(decoy_addr(DECOY_IP, 443)),
        Endpoint::udp(decoy_addr(DECOY_IP, 9999)),
    ];
    let counter = AtomicU32::new(1);
    let udp_cases = AtomicU32::new(0);
    let mut runner = TestRunner::new(Config {
        cases: 96,
        failure_persistence: None,
        ..Config::default()
    });
    let result = runner.run(&(input(), 0..endpoints.len()), |(bytes, which)| {
        let n = counter.fetch_add(1, Ordering::SeqCst);
        // A distinct source per case keeps per-source budgets out of the way.
        let peer = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n)),
            u16::try_from(20_000 + n % 40_000).unwrap_or(20_000),
        );
        let ep = endpoints[which];
        rt.block_on(async {
            if ep.transport == Transport::Udp {
                udp_cases.fetch_add(1, Ordering::SeqCst);
                prop_assert!(front.datagram(peer, ep, Bytes::from(bytes.clone())).await);
            } else {
                let mut io = front
                    .connect(peer, ep, 64 * 1024)
                    .await
                    .ok_or_else(|| TestCaseError::fail("endpoint not served"))?;
                let _ = io.write_all(&bytes).await;
                let _ = io.shutdown().await;
                let ended = tokio::time::timeout(Duration::from_secs(10), async {
                    let mut buf = [0u8; 4096];
                    loop {
                        match io.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                })
                .await;
                prop_assert!(ended.is_ok(), "session did not end for {:?}", bytes);
            }
            // Its summary.
            let ip = peer.ip().to_string();
            let mut found = false;
            for _ in 0..400 {
                let v = farm.event_values();
                if summaries(&v).iter().any(|e| {
                    e.pointer("/source/ip").and_then(|x| x.as_str()) == Some(ip.as_str())
                        && e.pointer("/source/port")
                            .and_then(serde_json::Value::as_u64)
                            == Some(u64::from(peer.port()))
                }) {
                    found = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            prop_assert!(found, "no summary for {peer} after {:?}", bytes);
            Ok(())
        })
    });
    if let Err(e) = result {
        panic!("{e}");
    }
    let events = farm.event_values();
    assert_events_valid(&events);
    let replies = front.replies().take();
    assert_eq!(replies.len(), udp_cases.load(Ordering::SeqCst) as usize);
    let metrics = farm.node().metrics_text();
    assert!(
        metrics.contains("rsh_farm_sessions_panicked 0"),
        "{metrics}"
    );
    let mut farm = farm;
    let report = rt.block_on(farm.stop());
    assert!(report.drained, "{report:?}");
}
