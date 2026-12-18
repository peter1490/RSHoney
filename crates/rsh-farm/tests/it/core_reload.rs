//! Reload: the catalogue documents a service read while building a decoy are part of the
//! decoy's input fingerprint, so editing one rebuilds that decoy (at the next poll, on
//! `NodeHandle::reload` or `SIGHUP`) and editing anything else does not.

use crate::common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::*;
use rsh_base::{BoxFuture, BoxedIo, Transport};
use rsh_core::fleet::Surface;
use rsh_farm::NodeConfig;
use rsh_farm::frontend::Endpoint;
use rsh_farm::frontend::channel::ChannelFrontend;
use rsh_farm::services::{DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Answers every connection with the text of descriptor `reload-test/banner`, read at build.
#[derive(Default)]
struct BannerService {
    builds: AtomicUsize,
}

struct BannerInstance {
    text: String,
}

impl Service for BannerService {
    fn name(&self) -> &'static str {
        "reload-test"
    }
    fn protocols(&self) -> &'static [&'static str] {
        &["reload-test"]
    }
    fn transports(&self) -> &'static [Transport] {
        &[Transport::Tcp]
    }
    fn build(&self, ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        self.builds.fetch_add(1, Ordering::SeqCst);
        let text = ctx
            .catalog
            .descriptor("reload-test", "banner")
            .map_err(|e| e.to_string())?;
        Ok(Arc::new(BannerInstance { text }))
    }
}

impl ServiceInstance for BannerInstance {
    fn profile(&self) -> Option<String> {
        None
    }
    fn serve(self: Arc<Self>, mut io: BoxedIo, _ctx: SessionCtx) -> BoxFuture<'static, SessionEnd> {
        Box::pin(async move {
            let _ = io.write_all(self.text.as_bytes()).await;
            let _ = io.shutdown().await;
            SessionEnd::reason("answered")
        })
    }
}

async fn banner(front: &ChannelFrontend, n: u16) -> String {
    let mut s = front
        .connect(
            std::net::SocketAddr::from(([198, 51, 100, 7], 20_000 + n)),
            Endpoint::tcp(decoy_addr(DECOY_IP, 7070)),
            4096,
        )
        .await
        .unwrap_or_else(|| panic!("refused"));
    let mut out = String::new();
    let _ = s.read_to_string(&mut out).await;
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn editing_a_document_a_service_read_rebuilds_its_decoy() {
    let front = Arc::new(ChannelFrontend::new(64));
    let svc = Arc::new(BannerService::default());
    let mut farm = Farm::start(FarmOpts {
        frontend: Some(front.clone()),
        services: vec![svc.clone()],
        configure: Some(Box::new(|c: &mut NodeConfig, dir: &std::path::Path| {
            let d = dir.join("descriptors").join("reload-test");
            std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
            std::fs::write(d.join("banner.txt"), "v1").unwrap_or_else(|e| panic!("{e}"));
            std::fs::write(d.join("other.txt"), "unrelated").unwrap_or_else(|e| panic!("{e}"));
            c.catalog.descriptors_dir = Some(dir.join("descriptors"));
        })),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![f.decoy_with(
                &f.decoy,
                DECOY_IP,
                vec![Surface {
                    port: 7070,
                    transport: Transport::Tcp,
                    protocol: "reload-test".into(),
                    tls: None,
                }],
            )]
        })),
        ..FarmOpts::default()
    })
    .await;
    let dir = farm.dir.path().join("descriptors").join("reload-test");
    assert_eq!(banner(&front, 1).await, "v1");
    let built = svc.builds.load(Ordering::SeqCst);

    // Nothing changed: no rebuild, by reload or by a poll finding the same generation.
    assert!(farm.node().reload().await.is_none());
    let polled = farm
        .node()
        .poll_now()
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(polled.is_none(), "{polled:?}");
    assert_eq!(svc.builds.load(Ordering::SeqCst), built);

    // An unrelated document changes: still nothing.
    std::fs::write(dir.join("other.txt"), "changed").unwrap_or_else(|e| panic!("{e}"));
    assert!(farm.node().reload().await.is_none());

    // The document the service read changes: the decoy is rebuilt and serves the new text.
    std::fs::write(dir.join("banner.txt"), "v2").unwrap_or_else(|e| panic!("{e}"));
    let report = farm
        .node()
        .reload()
        .await
        .unwrap_or_else(|| panic!("no rebuild"));
    assert_eq!(report.changed.len(), 1, "{report:?}");
    assert_eq!(svc.builds.load(Ordering::SeqCst), built + 1);
    assert_eq!(banner(&front, 2).await, "v2");

    // The same through the poll loop's path (same generation, edited document).
    std::fs::write(dir.join("banner.txt"), "v3").unwrap_or_else(|e| panic!("{e}"));
    let report = farm
        .node()
        .poll_now()
        .await
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|| panic!("no rebuild at poll"));
    assert_eq!(report.changed.len(), 1, "{report:?}");
    assert_eq!(banner(&front, 3).await, "v3");

    // The document disappears: the rebuild fails and the running version stays.
    std::fs::remove_file(dir.join("banner.txt")).unwrap_or_else(|e| panic!("{e}"));
    let report = farm
        .node()
        .reload()
        .await
        .unwrap_or_else(|| panic!("no reconcile"));
    assert_eq!(report.failed.len(), 1, "{report:?}");
    assert_eq!(report.rolled_back.len(), 1, "{report:?}");
    assert_eq!(banner(&front, 4).await, "v3");
    farm.stop().await;
}
