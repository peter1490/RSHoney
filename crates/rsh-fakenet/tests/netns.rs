//! Original-destination modes. The redirect rules need `CAP_NET_ADMIN`, so the tests that
//! install them run only inside a container with its own network namespace
//! (`tests/netns.sh`, which sets `RSH_FAKENET_NETNS=1`). **Never run them on a host's
//! network namespace.** The other tests run anywhere without a privilege.

#![cfg(target_os = "linux")]

mod common;

use std::net::{IpAddr, SocketAddr};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use rsh_base::SystemEnv;
use rsh_fakenet::{
    FakeNet, FakeNetConfig, FakeNetDeps, FakeNetEvent, ListenSpec, OriginalDestination, PortRange,
    StaticResolver,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn listener(address: IpAddr, port: u16, mode: OriginalDestination) -> FakeNetConfig {
    let mut cfg = base_config();
    cfg.listen.tcp = vec![ListenSpec {
        address,
        ports: vec![PortRange::single(port)],
        original_destination: mode,
    }];
    cfg
}

/// The destination and destination port recorded for one HTTP request sent to `target`.
async fn seen_destination(cfg: FakeNetConfig, target: Option<SocketAddr>) -> (SocketAddr, u16) {
    let h = start(cfg, StaticResolver::new(), Arc::default()).await;
    let target = target.unwrap_or_else(|| h.handle.bound().tcp[0]);
    let mut s = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(target))
        .await
        .expect("connect timed out")
        .expect("connect");
    s.write_all(b"GET / HTTP/1.1\r\nHost: c2.example\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut answer = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut answer))
        .await
        .expect("no answer")
        .unwrap();
    let events = wait_for(&h.observer, |ev| {
        ev.iter()
            .any(|e| matches!(e, FakeNetEvent::HttpRequest { .. }))
    })
    .await;
    let ctx = events
        .iter()
        .find_map(|e| match e {
            FakeNetEvent::HttpRequest { ctx, .. } => Some(ctx.clone()),
            _ => None,
        })
        .unwrap();
    h.handle.shutdown().await;
    (ctx.destination, ctx.destination_port)
}

#[tokio::test]
async fn netfilter_mode_without_a_nat_entry_reports_the_local_address() {
    let cfg = listener(LOCALHOST, 0, OriginalDestination::Netfilter);
    let (destination, port) = seen_destination(cfg, None).await;
    assert_eq!(destination.ip(), LOCALHOST);
    assert_eq!(destination.port(), port);
}

#[tokio::test]
async fn tproxy_without_the_privilege_does_not_start() {
    if rustix_is_root() {
        eprintln!("skipping: running as root, the bind would succeed");
        return;
    }
    let cfg = listener(LOCALHOST, 0, OriginalDestination::Tproxy);
    let started = FakeNet::start(cfg, FakeNetDeps::default(), Arc::new(SystemEnv::new())).await;
    // A listener that silently lost IP_TRANSPARENT would answer as something else.
    let Err(error) = started else {
        panic!("a transparent listener started without the privilege");
    };
    let error = error.to_string();
    assert!(error.contains("binding"), "{error}");
}

#[test]
fn modes_the_udp_listeners_cannot_honour_are_refused() {
    for mode in [OriginalDestination::Netfilter, OriginalDestination::Tproxy] {
        let mut cfg = base_config();
        cfg.listen.udp[0].original_destination = mode;
        assert!(cfg.validate().is_err(), "{mode:?}");
    }
}

fn rustix_is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .map(|l| l.split_whitespace().nth(2) == Some("0"))
        })
        .unwrap_or(false)
}

fn in_namespace() -> bool {
    let inside = std::env::var_os("RSH_FAKENET_NETNS").is_some_and(|v| v == "1");
    if !inside {
        eprintln!("skipping: needs its own network namespace with CAP_NET_ADMIN (tests/netns.sh)");
    }
    inside
}

fn run(command: &str) {
    let mut words = command.split_whitespace();
    let program = words.next().unwrap();
    let out = Command::new(program).args(words).output().unwrap();
    assert!(
        out.status.success(),
        "{command}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// An address of the namespace's own that packets to documentation addresses can use.
fn loopback_routes() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        run("ip link set lo up");
        run("ip addr add 192.0.2.1/32 dev lo");
        run("ip route add 203.0.113.0/24 dev lo src 192.0.2.1");
        run("ip route add 198.51.100.0/24 dev lo src 192.0.2.1");
    });
}

#[tokio::test]
async fn netfilter_mode_recovers_the_redirected_destination() {
    if !in_namespace() {
        return;
    }
    loopback_routes();
    run("iptables -t nat -A OUTPUT -p tcp -d 203.0.113.7 --dport 80 -j REDIRECT --to-ports 18080");
    let cfg = listener(LOCALHOST, 18080, OriginalDestination::Netfilter);
    let target: SocketAddr = "203.0.113.7:80".parse().unwrap();
    assert_eq!(seen_destination(cfg, Some(target)).await, (target, 80));
}

#[tokio::test]
async fn netfilter_mode_recovers_an_ipv4_destination_on_a_dual_stack_listener() {
    if !in_namespace() {
        return;
    }
    loopback_routes();
    run("iptables -t nat -A OUTPUT -p tcp -d 203.0.113.8 --dport 443 -j REDIRECT --to-ports 18081");
    let cfg = listener("::".parse().unwrap(), 18081, OriginalDestination::Netfilter);
    let target: SocketAddr = "203.0.113.8:443".parse().unwrap();
    let (destination, port) = seen_destination(cfg, Some(target)).await;
    assert_eq!(destination.ip().to_canonical(), target.ip());
    assert_eq!((destination.port(), port), (443, 443));
}

#[tokio::test]
async fn tproxy_mode_serves_a_foreign_destination() {
    if !in_namespace() {
        return;
    }
    loopback_routes();
    run("iptables -t mangle -A OUTPUT -p tcp -d 198.51.100.7 --dport 8443 -j MARK --set-mark 7");
    run("ip rule add fwmark 7 lookup 107");
    run("ip route add local 0.0.0.0/0 dev lo table 107");
    run(
        "iptables -t mangle -A PREROUTING -p tcp -d 198.51.100.7 --dport 8443 -j TPROXY \
         --on-ip 127.0.0.1 --on-port 18082 --tproxy-mark 7",
    );
    let cfg = listener(LOCALHOST, 18082, OriginalDestination::Tproxy);
    let target: SocketAddr = "198.51.100.7:8443".parse().unwrap();
    assert_eq!(seen_destination(cfg, Some(target)).await, (target, 8443));
}
