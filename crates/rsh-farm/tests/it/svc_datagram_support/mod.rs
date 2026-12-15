//! Helpers for the datagram service tests: a farm with SNMP and IKE surfaces, a UDP client,
//! the engines' own test clients (included in place from their crates), and event lookups.
#![allow(dead_code)]

/// rsh-proto-snmp's request builders and SNMPv3 manager.
#[path = "../../../../rsh-proto-snmp/tests/common/mod.rs"]
pub mod snmp_client;

/// rsh-proto-ike's IKEv1 and IKEv2 initiators.
#[path = "../../../../rsh-proto-ike/tests/support/mod.rs"]
pub mod ike_client;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::Transport;
use rsh_core::fleet::Surface;
use rsh_farm::NodeConfig;
use rsh_farm::frontend::channel::ChannelFrontend;
use rsh_farm::frontend::{Endpoint, Frontend};
use rsh_farm::services::ike::IkeService;
use rsh_farm::services::snmp::SnmpService;
use tokio::net::UdpSocket;

use crate::common::*;

// ---------------------------------------------------------------------------------------------
// Farm
// ---------------------------------------------------------------------------------------------

/// Surface ports of the datagram decoy.
pub const SNMP: u16 = 161;
pub const IKE: u16 = 500;
pub const IKE_NATT: u16 = 4500;

/// Community accepted through the persona account `snmp-ro` (not in the engine's table).
pub const HONEY_COMMUNITY: &str = "gw-ro-c0mmunity";
/// USM user whose pass phrase is the account password (`from_policy`).
pub const USM_USER: (&str, &str) = ("ops", "ops-auth-pass1");
/// IKE identity of a honey account, and its pre-shared key.
pub const IKE_IDENTITY: (&str, &str) = ("vpn-a.example.test", "honey-psk-a");

/// The svc-datagram fixture directory.
pub fn fixtures() -> PathBuf {
    crate_dir().join("tests/fixtures/svc-datagram")
}

fn udp(port: u16, protocol: &str) -> Surface {
    Surface {
        port,
        transport: Transport::Udp,
        protocol: protocol.into(),
        tls: None,
    }
}

/// SNMP on 161, IKE on 500 and 4500.
pub fn datagram_surfaces() -> Vec<Surface> {
    vec![udp(SNMP, "snmp"), udp(IKE, "ike"), udp(IKE_NATT, "ike")]
}

/// Which SNMP service descriptor to register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnmpTree {
    /// `illustrative-snmp-service.yaml`: rsh-proto-snmp's object tree.
    Tree,
    /// `illustrative-snmp-walk-service.yaml`: rsh-proto-snmp's walk text, imported.
    Walk,
}

/// Registers the persona, the service descriptors and the engine documents (the engines'
/// own fixtures in place, the farm's adapted copies under `tests/fixtures/svc-datagram`).
pub fn configure_datagram(c: &mut NodeConfig, tree: SnmpTree) {
    let fx = fixtures();
    let engines = crate_dir().join("..");
    let cat = &mut c.catalog;
    for p in cat.personas.values_mut() {
        *p = fx.join("illustrative-persona-vpn-gw-01.yaml");
    }
    let mut put = |kind: &str, name: &str, path: PathBuf| {
        cat.descriptors
            .entry(kind.into())
            .or_default()
            .insert(name.into(), path);
    };
    put(
        "snmp",
        "illustrative-gateway",
        fx.join(match tree {
            SnmpTree::Tree => "illustrative-snmp-service.yaml",
            SnmpTree::Walk => "illustrative-snmp-walk-service.yaml",
        }),
    );
    put(
        "snmp-persona",
        "illustrative-farm-router",
        fx.join("illustrative-snmp-persona.yaml"),
    );
    put(
        "snmp-tree",
        "illustrative-device",
        engines.join("rsh-proto-snmp/tests/fixtures/illustrative-device.tree.yaml"),
    );
    put(
        "snmp-walk",
        "illustrative-walk",
        engines.join("rsh-proto-snmp/tests/fixtures/illustrative-walk.txt"),
    );
    put(
        "ike",
        "illustrative-gateway",
        fx.join("illustrative-ike-service.yaml"),
    );
    put(
        "ike-persona",
        "illustrative-farm-gateway",
        fx.join("illustrative-ike-persona.yaml"),
    );
    put(
        "ike-vendor-ids",
        "illustrative-vendor-ids",
        engines.join("rsh-proto-ike/tests/fixtures/illustrative-vendor-ids.yaml"),
    );
}

/// A farm serving one decoy with the datagram surfaces, and the two services (to read their
/// instances' state).
pub struct DatagramFarm {
    pub farm: Farm,
    pub snmp: Arc<SnmpService>,
    pub ike: Arc<IkeService>,
    pub channel: Option<Arc<ChannelFrontend>>,
}

/// How to start a [`DatagramFarm`].
#[derive(Clone, Copy, Debug)]
pub struct DatagramOpts {
    pub tree: SnmpTree,
    /// Drive the node through an in-memory frontend (spoofed sources) instead of sockets.
    pub channel: bool,
    /// The node's `limits.max_datagrams_in_flight`, when set.
    pub in_flight: Option<usize>,
}

impl Default for DatagramOpts {
    fn default() -> Self {
        Self {
            tree: SnmpTree::Tree,
            channel: false,
            in_flight: None,
        }
    }
}

impl DatagramFarm {
    pub async fn start(opts: DatagramOpts) -> Self {
        let snmp = Arc::new(SnmpService::new());
        let ike = Arc::new(IkeService::new());
        let channel = opts.channel.then(|| Arc::new(ChannelFrontend::new(4096)));
        let tree = opts.tree;
        let in_flight = opts.in_flight;
        let farm = Farm::start(FarmOpts {
            configure: Some(Box::new(move |c: &mut NodeConfig, _| {
                configure_datagram(c, tree);
                if let Some(n) = in_flight {
                    c.limits.max_datagrams_in_flight = n;
                }
            })),
            decoys_from: Some(Box::new(|f: &Fleet| {
                vec![f.decoy_with(&f.decoy, DECOY_IP, datagram_surfaces())]
            })),
            services: vec![snmp.clone(), ike.clone()],
            frontend: channel.clone().map(|c| c as Arc<dyn Frontend>),
            ..FarmOpts::default()
        })
        .await;
        Self {
            farm,
            snmp,
            ike,
            channel,
        }
    }

    /// The real socket of a decoy UDP port.
    pub fn udp_addr(&self, port: u16) -> SocketAddr {
        self.farm
            .node()
            .bound(&Endpoint::udp(decoy_addr(DECOY_IP, port)))
            .unwrap_or_else(|| panic!("udp {port} not bound"))
    }

    /// Delivers a datagram through the in-memory frontend.
    pub async fn inject(&self, peer: SocketAddr, port: u16, payload: &[u8]) -> bool {
        let ch = self
            .channel
            .as_ref()
            .unwrap_or_else(|| panic!("no channel frontend"));
        ch.datagram(
            peer,
            Endpoint::udp(decoy_addr(DECOY_IP, port)),
            bytes::Bytes::copy_from_slice(payload),
        )
        .await
    }
}

// ---------------------------------------------------------------------------------------------
// UDP client
// ---------------------------------------------------------------------------------------------

/// A UDP client on an ephemeral loopback port.
pub struct Udp {
    pub sock: UdpSocket,
}

impl Udp {
    pub async fn new() -> Self {
        let sock = UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind: {e}"));
        Self { sock }
    }

    pub fn local(&self) -> SocketAddr {
        self.sock
            .local_addr()
            .unwrap_or_else(|e| panic!("local addr: {e}"))
    }

    pub async fn send(&self, to: SocketAddr, bytes: &[u8]) {
        self.sock
            .send_to(bytes, to)
            .await
            .unwrap_or_else(|e| panic!("send: {e}"));
    }

    /// The next datagram within `wait`.
    pub async fn recv(&self, wait: Duration) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; 65_536];
        match tokio::time::timeout(wait, self.sock.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) => {
                buf.truncate(n);
                Some(buf)
            }
            _ => None,
        }
    }

    /// Sends and waits up to two seconds for one answer.
    pub async fn ask(&self, to: SocketAddr, bytes: &[u8]) -> Option<Vec<u8>> {
        self.send(to, bytes).await;
        self.recv(Duration::from_secs(2)).await
    }

    /// Sends and expects silence for `wait`.
    pub async fn silent(&self, to: SocketAddr, bytes: &[u8], wait: Duration) -> bool {
        self.send(to, bytes).await;
        self.recv(wait).await.is_none()
    }
}

// ---------------------------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------------------------

pub fn str_at<'a>(e: &'a serde_json::Value, p: &str) -> Option<&'a str> {
    e.pointer(p).and_then(|v| v.as_str())
}

/// The first string under `key`, anywhere in `v`.
pub fn find_str<'a>(v: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    match v {
        serde_json::Value::Object(m) => {
            if let Some(s) = m.get(key).and_then(|x| x.as_str()) {
                return Some(s);
            }
            m.values().find_map(|x| find_str(x, key))
        }
        serde_json::Value::Array(a) => a.iter().find_map(|x| find_str(x, key)),
        _ => None,
    }
}

/// Events of `dataset` whose `event.action` is `action`.
pub fn actions<'a>(
    v: &'a [serde_json::Value],
    dataset: &str,
    action: &str,
) -> Vec<&'a serde_json::Value> {
    of_dataset(v, dataset)
        .into_iter()
        .filter(|e| str_at(e, "/event/action") == Some(action))
        .collect()
}

/// Credential events of `service`.
pub fn credentials<'a>(v: &'a [serde_json::Value], service: &str) -> Vec<&'a serde_json::Value> {
    of_dataset(v, "rshoney.credential")
        .into_iter()
        .filter(|e| str_at(e, "/rshoney/credential/service") == Some(service))
        .collect()
}

/// Polls `f` every 50 ms for up to `secs` seconds.
pub async fn until(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let rounds = secs.saturating_mul(20).max(1);
    for _ in 0..rounds {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(f(), "timed out waiting for {what}");
}
