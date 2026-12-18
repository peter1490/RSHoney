//! Docker twins' default route into the fake internet, and bandwidth shaping inside the twin's
//! network namespace.
//!
//! # Topology (one set per twin, in addition to the twin, forwarder and networks)
//!
//! ```text
//!  twin network namespace                         twin network (internal)        uplink
//!  ┌───────────────────────────────────────┐
//!  │ twin ─► nat OUTPUT (RSH_EGRESS)        │
//!  │   TCP ─► 127.0.0.1:egress_port ──┐     │
//!  │   DNS ─► 127.0.0.1:dns_port  ──┐ │     │
//!  │        egress agent (sidecar) │ │     │
//!  └───────────────────────────────┼─┼─────┘
//!                                  │ └─ PROXY v2 (twin, original destination) ─►┐
//!                                  └─── DNS (UDP/TCP) ─────────────────────────►│
//!                                                    gateway <gw>:relay_port, <gw>:53
//!                                                      ├─ PROXY v2 + twin id ──► rsh-fakenet gateway listener
//!                                                      └─ DNS ─────────────────► rsh-fakenet DNS
//! ```
//!
//! * **Egress agent** (`<prefix>-<id>-egr`): shares the twin's network namespace
//!   (`--network container:`), never its process or mount namespace. At start it sets the
//!   twin's default route to the gateway and installs NAT rules in that namespace: every TCP
//!   connection leaving it is redirected to a local haproxy, which recovers the original
//!   destination (`SO_ORIGINAL_DST`) and sends it to the gateway in a PROXY protocol v2
//!   header; every DNS query (UDP or TCP port 53, Docker's embedded resolver included) goes
//!   to a local dnsmasq that forwards to the gateway. Anything else leaving for an address
//!   outside the twin subnet is dropped. The rules belong to the namespace, not to the agent:
//!   the twin (no `NET_ADMIN`) cannot change them, and if the agent dies they stay in place
//!   and outbound connections fail.
//! * **Gateway** (`<prefix>-<id>-gw`): on the twin network at `network.gateway` and on an
//!   uplink network. haproxy relays the agent's streams to exactly one upstream (the
//!   rsh-fakenet gateway listener), keeping the PROXY addresses and adding the twin identifier
//!   as the unique-id TLV; dnsmasq forwards DNS to exactly one resolver (rsh-fakenet). Its
//!   filter accepts only those flows from the twin's address and lets it talk only to those
//!   two upstreams. It never forwards packets.
//!
//! Why not just route through the gateway: on an `--internal` Docker network the host drops
//! bridged packets addressed outside the subnet whenever `br_netfilter` is active, so a plain
//! "default via gateway" depends on host state. With the agent, everything that leaves the
//! twin's namespace is addressed to the gateway, inside the subnet.
//!
//! Every value in the scripts and configurations below is a typed address, port, number or
//! the pool-generated twin identifier; nothing comes from a descriptor string or from the
//! twin.
//!
//! The helper image needs `/bin/sh`, `haproxy` (2.x, Linux build with TPROXY support, which
//! is the default), `dnsmasq`, `iptables` and `iproute2` (`ip`, `tc`); see
//! `gateway/Dockerfile` in this crate.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::error::TwinError;
use crate::id::{TwinId, is_label};
use crate::spec::{Ipv4Cidr, ResourceLimits};

fn d_relay_port() -> u16 {
    15_000
}
fn d_egress_port() -> u16 {
    15_001
}
fn d_dns_port() -> u16 {
    15_053
}
fn d_max_conn() -> u32 {
    256
}
fn d_idle() -> u32 {
    300
}
fn d_memory() -> u32 {
    32
}

/// Gateway settings (driver configuration, not per kind).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    /// The rsh-fakenet gateway listener (`listen.gateway`, PROXY protocol), as reachable
    /// from the uplink network.
    pub upstream: SocketAddr,
    /// The rsh-fakenet DNS service (UDP and TCP), as reachable from the uplink network.
    pub dns_upstream: SocketAddr,
    /// An existing Docker network every gateway joins to reach the fake internet (created by
    /// the operator, ideally with inter-container traffic disabled). `None`: the driver
    /// creates one uplink network per twin (`<prefix>-<id>-upl`).
    #[serde(default)]
    pub uplink_network: Option<String>,
    /// Masquerade on per-twin uplink networks. Off by default (the gateway then reaches only
    /// addresses the host routes without NAT, such as the host's own bridge address).
    #[serde(default)]
    pub uplink_masquerade: bool,
    /// Gateway relay port on the twin network (PROXY protocol from the egress agent).
    #[serde(default = "d_relay_port")]
    pub relay_port: u16,
    /// Egress agent's local TCP port in the twin's namespace (visible to the twin).
    #[serde(default = "d_egress_port")]
    pub egress_port: u16,
    /// Egress agent's local DNS port in the twin's namespace (visible to the twin).
    #[serde(default = "d_dns_port")]
    pub dns_port: u16,
    /// Concurrent relayed connections per twin (haproxy `maxconn`, agent and gateway).
    #[serde(default = "d_max_conn")]
    pub max_connections: u32,
    /// A relayed connection idle for this long is closed.
    #[serde(default = "d_idle")]
    pub idle_timeout_secs: u32,
    /// Memory cap of each helper container in MiB.
    #[serde(default = "d_memory")]
    pub memory_mib: u32,
}

impl GatewayConfig {
    /// Validates ports, addresses and bounds.
    pub fn validate(&self) -> Result<(), TwinError> {
        let ports = [self.relay_port, self.egress_port, self.dns_port];
        if ports.iter().any(|p| *p < 1024) {
            return Err(TwinError::config(
                "gateway relay_port, egress_port and dns_port must be >= 1024",
            ));
        }
        if self.relay_port == self.egress_port
            || self.relay_port == self.dns_port
            || self.egress_port == self.dns_port
        {
            return Err(TwinError::config("gateway ports must differ"));
        }
        for (what, a) in [
            ("upstream", self.upstream),
            ("dns_upstream", self.dns_upstream),
        ] {
            if a.port() == 0 || a.ip().is_unspecified() || a.ip().is_multicast() {
                return Err(TwinError::config(format!(
                    "gateway {what} {a} must be a unicast address and port"
                )));
            }
            if !a.is_ipv4() {
                return Err(TwinError::config(format!(
                    "gateway {what} {a} must be IPv4 (twin networks are IPv4)"
                )));
            }
        }
        if let Some(n) = &self.uplink_network
            && !is_label(n, 64)
        {
            return Err(TwinError::config(format!("invalid uplink network {n:?}")));
        }
        if self.max_connections == 0
            || self.max_connections > 65_536
            || self.idle_timeout_secs == 0
            || self.memory_mib < 8
        {
            return Err(TwinError::config(
                "gateway max_connections must be 1..=65536, idle_timeout_secs > 0, memory_mib >= 8",
            ));
        }
        Ok(())
    }
}

/// Addresses of one twin's gateway set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GatewayPlan {
    pub subnet: Ipv4Cidr,
    pub twin: Ipv4Addr,
    pub gateway: Ipv4Addr,
}

fn os(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}

/// The common lock-down of a helper container (our image, not the attacker's).
fn helper_flags(memory_mib: u32, caps: &[&str]) -> Vec<OsString> {
    let mut a = os(&["--read-only", "--tmpfs", "/tmp:rw,size=1m,mode=1777"]);
    a.extend(os(&["--cap-drop", "ALL"]));
    for c in caps {
        a.push("--cap-add".into());
        a.push((*c).into());
    }
    a.extend(os(&[
        "--security-opt",
        "no-new-privileges=true",
        "--restart",
        "no",
        "--pids-limit",
        "32",
        "--cpus",
        "0.250",
    ]));
    a.push("--memory".into());
    a.push(format!("{memory_mib}m").into());
    a.push("--memory-swap".into());
    a.push(format!("{memory_mib}m").into());
    a
}

/// haproxy configuration of the egress agent: local listener → gateway, PROXY v2 carrying the
/// original destination.
pub(crate) fn agent_haproxy(cfg: &GatewayConfig, plan: &GatewayPlan) -> String {
    let mut c = haproxy_head(cfg);
    let _ = write!(
        c,
        "frontend egress\n    bind 127.0.0.1:{port}\n    maxconn {max}\n    default_backend gateway\n\
         backend gateway\n    server gateway {gw}:{relay} send-proxy-v2\n",
        port = cfg.egress_port,
        max = cfg.max_connections,
        gw = plan.gateway,
        relay = cfg.relay_port,
    );
    c
}

/// haproxy configuration of the gateway: PROXY from the agent → the fake internet, with the
/// twin identifier added as the unique-id TLV.
pub(crate) fn gateway_haproxy(cfg: &GatewayConfig, plan: &GatewayPlan, id: &TwinId) -> String {
    let mut c = haproxy_head(cfg);
    let _ = write!(
        c,
        "frontend relay\n    bind {gw}:{relay} accept-proxy\n    maxconn {max}\n    unique-id-format {id}\n    default_backend fakenet\n\
         backend fakenet\n    server fakenet {up} send-proxy-v2 proxy-v2-options unique-id\n",
        gw = plan.gateway,
        relay = cfg.relay_port,
        max = cfg.max_connections,
        up = cfg.upstream,
    );
    c
}

fn haproxy_head(cfg: &GatewayConfig) -> String {
    format!(
        "global\n    maxconn {max}\n    user haproxy\n    group haproxy\n\
         defaults\n    mode tcp\n    timeout connect 5s\n    timeout client {idle}s\n    timeout server {idle}s\n",
        max = cfg.max_connections,
        idle = cfg.idle_timeout_secs,
    )
}

/// `tc` commands limiting every interface of the current namespace to `limits` (token bucket
/// on egress, policer on ingress), as one shell fragment.
pub(crate) fn shaping_script(limits: &ResourceLimits) -> String {
    let rate = limits.bandwidth_kbit;
    // Bucket of a tenth of a second of traffic, at least 16 KiB.
    let burst = (limits.bandwidth_bytes_per_sec() / 10).max(16 * 1024);
    format!(
        "for d in $(ls /sys/class/net); do [ \"$d\" = lo ] && continue; \
         tc qdisc replace dev \"$d\" root tbf rate {rate}kbit burst {burst} latency 400ms; \
         tc qdisc replace dev \"$d\" handle ffff: ingress; \
         tc filter add dev \"$d\" parent ffff: protocol all prio 1 u32 match u32 0 0 \
         police rate {rate}kbit burst {burst} drop flowid :1; done; "
    )
}

/// Shell script of the egress agent. `shape` adds bandwidth shaping.
pub(crate) fn agent_script(
    cfg: &GatewayConfig,
    plan: &GatewayPlan,
    shape: Option<&ResourceLimits>,
) -> String {
    let gw = plan.gateway;
    let subnet = plan.subnet;
    let dns = cfg.dns_port;
    let egress = cfg.egress_port;
    let mut s = String::from("set -e; printf '%s' \"$RSH_TWIN_HAPROXY\" > /tmp/haproxy.cfg; ");
    // Order matters for failing closed: the filter that drops off-subnet traffic first, then
    // the redirections, and the default route last. `set -e` stops at the first failure, and
    // a twin network has no default route of its own.
    let _ = write!(
        s,
        "{{ ip6tables -A OUTPUT -o lo -j ACCEPT && ip6tables -P OUTPUT DROP; }} 2>/dev/null || true; \
         iptables -N RSH_EGRESS_F; iptables -I OUTPUT 1 -j RSH_EGRESS_F; \
         iptables -A RSH_EGRESS_F -o lo -j RETURN; \
         iptables -A RSH_EGRESS_F -d {subnet} -j RETURN; \
         iptables -A RSH_EGRESS_F -j DROP; \
         iptables -t nat -N RSH_EGRESS; iptables -t nat -I OUTPUT 1 -j RSH_EGRESS; \
         iptables -t nat -A RSH_EGRESS -m owner --uid-owner dnsmasq -d {gw} -p udp --dport 53 -j RETURN; \
         iptables -t nat -A RSH_EGRESS -m owner --uid-owner dnsmasq -d {gw} -p tcp --dport 53 -j RETURN; \
         iptables -t nat -A RSH_EGRESS -p udp --dport 53 -j REDIRECT --to-ports {dns}; \
         iptables -t nat -A RSH_EGRESS -p tcp --dport 53 -j REDIRECT --to-ports {dns}; \
         iptables -t nat -A RSH_EGRESS -o lo -j RETURN; \
         iptables -t nat -A RSH_EGRESS -d {subnet} -j RETURN; \
         iptables -t nat -A RSH_EGRESS -p tcp -j REDIRECT --to-ports {egress}; \
         ip route replace default via {gw}; "
    );
    if let Some(l) = shape {
        s.push_str(&shaping_script(l));
    }
    let _ = write!(
        s,
        "( dnsmasq -k --no-resolv --no-hosts --cache-size=0 --user=dnsmasq \
         --pid-file=/tmp/dnsmasq.pid --listen-address=127.0.0.1 --bind-interfaces \
         --port={dns} --server={gw}#53; kill -TERM 1 ) & \
         exec haproxy -db -f /tmp/haproxy.cfg"
    );
    s
}

/// Shell script of the gateway.
pub(crate) fn gateway_script(cfg: &GatewayConfig, plan: &GatewayPlan) -> String {
    let gw = plan.gateway;
    let twin = plan.twin;
    let relay = cfg.relay_port;
    let up_ip = cfg.upstream.ip();
    let up_port = cfg.upstream.port();
    let dns_ip = cfg.dns_upstream.ip();
    let dns_port = cfg.dns_upstream.port();
    let mut s = String::from("set -e; printf '%s' \"$RSH_TWIN_HAPROXY\" > /tmp/haproxy.cfg; ");
    let _ = write!(
        s,
        "iptables -P FORWARD DROP; \
         iptables -A INPUT -i lo -j ACCEPT; \
         iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT; \
         iptables -A INPUT -s {twin} -d {gw} -p tcp --dport {relay} -j ACCEPT; \
         iptables -A INPUT -s {twin} -d {gw} -p udp --dport 53 -j ACCEPT; \
         iptables -A INPUT -s {twin} -d {gw} -p tcp --dport 53 -j ACCEPT; \
         iptables -A INPUT -j DROP; \
         iptables -A OUTPUT -o lo -j ACCEPT; \
         iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT; \
         iptables -A OUTPUT -d {up_ip} -p tcp --dport {up_port} -j ACCEPT; \
         iptables -A OUTPUT -d {dns_ip} -p udp --dport {dns_port} -j ACCEPT; \
         iptables -A OUTPUT -d {dns_ip} -p tcp --dport {dns_port} -j ACCEPT; \
         iptables -A OUTPUT -j DROP; \
         ( dnsmasq -k --no-resolv --no-hosts --cache-size=0 --user=dnsmasq \
         --pid-file=/tmp/dnsmasq.pid --listen-address={gw} --bind-interfaces --port=53 \
         --server={dns_ip}#{dns_port}; kill -TERM 1 ) & \
         exec haproxy -db -f /tmp/haproxy.cfg"
    );
    s
}

/// `docker create` arguments of the gateway container. It is created on `uplink`; the driver
/// then connects it to the twin network at the gateway address.
pub(crate) fn gateway_args(
    name: &str,
    labels: Vec<OsString>,
    uplink: &str,
    image: &str,
    cfg: &GatewayConfig,
    plan: &GatewayPlan,
    id: &TwinId,
) -> Vec<OsString> {
    let mut a: Vec<OsString> = os(&["create", "--name"]);
    a.push(name.into());
    a.extend(labels);
    a.push("--network".into());
    a.push(uplink.into());
    a.extend(helper_flags(
        cfg.memory_mib,
        &[
            "NET_ADMIN",
            "NET_RAW",
            "NET_BIND_SERVICE",
            "SETUID",
            "SETGID",
        ],
    ));
    a.push("--env".into());
    a.push(format!("RSH_TWIN_HAPROXY={}", gateway_haproxy(cfg, plan, id)).into());
    a.extend(os(&["--entrypoint", "/bin/sh"]));
    a.push(image.into());
    a.push("-c".into());
    a.push(gateway_script(cfg, plan).into());
    a
}

/// `docker create` arguments of the egress agent, sharing `twin_container`'s network
/// namespace.
pub(crate) fn agent_args(
    name: &str,
    labels: Vec<OsString>,
    twin_container: &str,
    image: &str,
    cfg: &GatewayConfig,
    plan: &GatewayPlan,
    shape: Option<&ResourceLimits>,
) -> Vec<OsString> {
    let mut a: Vec<OsString> = os(&["create", "--name"]);
    a.push(name.into());
    a.extend(labels);
    a.push("--network".into());
    a.push(format!("container:{twin_container}").into());
    a.extend(helper_flags(
        cfg.memory_mib,
        &["NET_ADMIN", "NET_RAW", "SETUID", "SETGID"],
    ));
    a.push("--env".into());
    a.push(format!("RSH_TWIN_HAPROXY={}", agent_haproxy(cfg, plan)).into());
    a.extend(os(&["--entrypoint", "/bin/sh"]));
    a.push(image.into());
    a.push("-c".into());
    a.push(agent_script(cfg, plan, shape).into());
    a
}

/// `docker run --rm` arguments of the one-shot shaper (bandwidth limits without a gateway).
pub(crate) fn shaper_args(
    name: &str,
    labels: Vec<OsString>,
    twin_container: &str,
    image: &str,
    limits: &ResourceLimits,
) -> Vec<OsString> {
    let mut a: Vec<OsString> = os(&["run", "--rm", "--name"]);
    a.push(name.into());
    a.extend(labels);
    a.push("--network".into());
    a.push(format!("container:{twin_container}").into());
    a.extend(helper_flags(16, &["NET_ADMIN"]));
    a.extend(os(&["--entrypoint", "/bin/sh"]));
    a.push(image.into());
    a.push("-c".into());
    a.push(format!("set -e; {}", shaping_script(limits)).into());
    a
}

/// The IPv4 address of `container` on `network`, from
/// `docker inspect --format '{{json .NetworkSettings.Networks}}'`.
pub(crate) fn parse_network_address(json: &str, network: &str) -> Option<Ipv4Addr> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let ip = v.get(network)?.get("IPAddress")?.as_str()?;
    match ip.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(_) => None,
    }
}

/// Picks the gateway address: the descriptor's, else the first of host 1, 2, 3 that is neither
/// the twin nor the network's IPAM gateway.
pub(crate) fn pick_gateway(
    subnet: Ipv4Cidr,
    wanted: Option<Ipv4Addr>,
    twin: Ipv4Addr,
    ipam_gateway: Option<Ipv4Addr>,
) -> Option<Ipv4Addr> {
    if let Some(g) = wanted {
        return (subnet.contains(g) && g != twin && Some(g) != ipam_gateway).then_some(g);
    }
    [1u32, 2, 3]
        .into_iter()
        .filter_map(|n| subnet.host(n))
        .find(|ip| *ip != twin && Some(*ip) != ipam_gateway)
}
