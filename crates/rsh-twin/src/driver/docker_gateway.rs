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
//! * **Egress agent**: shares the twin's network namespace
//!   (`--network container:`), never its process or mount namespace. At start it sets the
//!   twin's default route to the gateway and installs NAT rules in that namespace: every TCP
//!   connection leaving it is redirected to a local haproxy, which recovers the original
//!   destination (`SO_ORIGINAL_DST`) and sends it to the gateway in a PROXY protocol v2
//!   header; every DNS query (UDP or TCP port 53, Docker's embedded resolver included) goes
//!   to a local dnsmasq that forwards to the gateway. Docker's resolver is otherwise
//!   unreachable. Anything else leaving for an address
//!   outside the twin subnet is dropped, unless the UDP relay below is configured. The rules
//!   belong to the namespace, not to the agent:
//!   the twin (no `NET_ADMIN`) cannot change them, and if the agent dies they stay in place
//!   and outbound connections fail.
//! * **Gateway**: on the twin network at `network.gateway` and on an
//!   uplink network. haproxy relays the agent's streams to exactly one upstream (the
//!   rsh-fakenet gateway listener), keeping the PROXY addresses and adding the twin identifier
//!   as the unique-id TLV; dnsmasq forwards DNS to exactly one resolver (rsh-fakenet). Its
//!   filter accepts only those flows from the twin's address and lets it talk only to those
//!   two upstreams. It never forwards packets.
//!
//! * **UDP relay** (only with [`GatewayConfig::udp_upstream`]): the agent hands the twin's other
//!   datagrams to `rsh-udp-relay` with `TPROXY`, which keeps their destination. The relay
//!   writes them to one TCP stream to the gateway, which forwards it under the twin's
//!   identifier to an rsh-fakenet gateway listener with `datagrams: true`; answers come back
//!   the same way (see [`crate::udp_relay`]). Not relayed, and dropped as without it: datagrams
//!   to the twin's own subnet, broadcast and multicast. It stays dropped too when the helper
//!   image has no `rsh-udp-relay`, when the relay or its rules cannot be set up, and when the
//!   relay ends.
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
//! is the default), `dnsmasq`, `iptables` and `iproute2` (`ip`, `tc`), and for the UDP relay
//! `rsh-udp-relay`; see `gateway/Dockerfile` and `gateway/build.sh` in this crate.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use serde::{Deserialize, Serialize};

use super::docker::{HELPER_LOGS, NO_CORE};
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
fn d_udp_relay_port() -> u16 {
    15_002
}
fn d_udp_agent_port() -> u16 {
    15_054
}
/// Tunnels one twin may hold to the datagram listener (the relay uses one).
const UDP_TUNNELS: u32 = 4;
/// Marks the datagrams handed to the relay, and names its routing table. The twin can read it
/// (`ip rule`): the value the kernel's own TPROXY example uses says nothing about us.
const UDP_MARK: u32 = 1;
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
    /// creates one uplink network per twin.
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
    /// An rsh-fakenet gateway listener with `datagrams: true`, as reachable from the uplink
    /// network: the twin's UDP other than DNS is relayed there. `None`: it is dropped.
    #[serde(default)]
    pub udp_upstream: Option<SocketAddr>,
    /// Gateway port on the twin network for the UDP relay's stream.
    #[serde(default = "d_udp_relay_port")]
    pub udp_relay_port: u16,
    /// UDP relay's local port in the twin's namespace (visible to the twin).
    #[serde(default = "d_udp_agent_port")]
    pub udp_agent_port: u16,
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
        let ports = [
            self.relay_port,
            self.egress_port,
            self.dns_port,
            self.udp_relay_port,
            self.udp_agent_port,
        ];
        if ports.iter().any(|p| *p < 1024) {
            return Err(TwinError::config("gateway ports must be >= 1024"));
        }
        if ports
            .iter()
            .enumerate()
            .any(|(i, p)| ports.iter().skip(i + 1).any(|q| q == p))
        {
            return Err(TwinError::config("gateway ports must differ"));
        }
        if self.udp_upstream == Some(self.upstream) {
            return Err(TwinError::config(
                "gateway udp_upstream must be a datagram listener of its own, not upstream",
            ));
        }
        for (what, a) in [
            ("upstream", self.upstream),
            ("dns_upstream", self.dns_upstream),
        ]
        .into_iter()
        .chain(self.udp_upstream.map(|a| ("udp_upstream", a)))
        {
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
    let mut a = os(&[
        "--pull",
        "never",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,size=1m,mode=1777",
    ]);
    a.extend(os(&HELPER_LOGS));
    a.extend(os(&NO_CORE));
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

/// Shell conditions, each followed by `&&`, that hold once the egress agent listens on its two
/// ports. (The kernel's tables write 127.0.0.1 as `0100007F` on the little-endian machines
/// twins run on; `0A` is a listener.)
pub(crate) fn agent_listens(cfg: &GatewayConfig) -> String {
    format!(
        "grep -q ' 0100007F:{:04X} 00000000:0000 0A ' /proc/net/tcp && \
         grep -q ' 0100007F:{:04X} ' /proc/net/udp && ",
        cfg.egress_port, cfg.dns_port
    )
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
///
/// The twin can reach the relay port itself and write its own PROXY header, so nothing in
/// that header is taken as identity: the source address is replaced by the twin's (the source
/// port is kept), and the identifier is the gateway's own. The destination is the twin's to
/// choose either way.
pub(crate) fn gateway_haproxy(cfg: &GatewayConfig, plan: &GatewayPlan, id: &TwinId) -> String {
    let mut c = haproxy_head(cfg);
    let _ = write!(
        c,
        "frontend relay\n    bind {gw}:{relay} accept-proxy\n    maxconn {max}\n\
         \x20   tcp-request session set-var(sess.port) src_port\n\
         \x20   tcp-request session set-src str({twin})\n\
         \x20   tcp-request session set-src-port var(sess.port)\n\
         \x20   unique-id-format {id}\n    default_backend fakenet\n\
         backend fakenet\n    server fakenet {up} send-proxy-v2 proxy-v2-options unique-id\n",
        gw = plan.gateway,
        twin = plan.twin,
        relay = cfg.relay_port,
        max = cfg.max_connections,
        up = cfg.upstream,
    );
    if let Some(udp) = cfg.udp_upstream {
        let _ = write!(
            c,
            "frontend datagrams\n    bind {gw}:{port}\n    maxconn {UDP_TUNNELS}\n\
             \x20   unique-id-format {id}\n    default_backend fakenet_datagrams\n\
             backend fakenet_datagrams\n    server fakenet {udp} send-proxy-v2 proxy-v2-options unique-id\n",
            gw = plan.gateway,
            port = cfg.udp_relay_port,
        );
    }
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
/// on egress, policer on ingress), as one shell fragment. With the bonding module loaded,
/// `/sys/class/net` also holds a plain file, `bonding_masters`, which is no interface.
pub(crate) fn shaping_script(limits: &ResourceLimits) -> String {
    let rate = limits.bandwidth_kbit;
    // Bucket of a tenth of a second of traffic, at least 16 KiB.
    let burst = (limits.bandwidth_bytes_per_sec() / 10).max(16 * 1024);
    format!(
        "for d in $(ls /sys/class/net); do [ \"$d\" = lo ] && continue; \
         [ -d \"/sys/class/net/$d\" ] || continue; \
         tc qdisc replace dev \"$d\" root tbf rate {rate}kbit burst {burst} latency 400ms; \
         tc qdisc replace dev \"$d\" handle ffff: ingress; \
         tc filter add dev \"$d\" parent ffff: protocol all prio 1 u32 match u32 0 0 \
         police rate {rate}kbit burst {burst} drop flowid :1; done; "
    )
}

/// Drops IPv6 on `chains` (loopback excepted). A namespace whose `ip6tables` does not work is
/// accepted only if it has no IPv6 default route either; otherwise the script stops.
fn ipv6_drop(chains: &[&str]) -> String {
    let mut rules = Vec::new();
    for chain in chains {
        let interface = match *chain {
            "INPUT" => Some("-i"),
            "OUTPUT" => Some("-o"),
            _ => None,
        };
        if let Some(flag) = interface {
            rules.push(format!("ip6tables -A {chain} {flag} lo -j ACCEPT"));
        }
        rules.push(format!("ip6tables -P {chain} DROP"));
    }
    format!(
        "{{ {}; }} 2>/dev/null || [ -z \"$(ip -6 route show default 2>/dev/null)\" ]; ",
        rules.join(" && ")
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
    let relay = cfg.relay_port;
    let mut s = String::from("set -e; printf '%s' \"$RSH_TWIN_HAPROXY\" > /tmp/haproxy.cfg; ");
    // Order matters for failing closed: the filter first, then the redirections, and the
    // default route last. `set -e` stops at the first failure, and a twin network has no
    // default route of its own.
    //
    // Docker's resolver (127.0.0.11) answers on a port the twin can read from /proc/net, and
    // names the neighbours. Its port 53 is redirected to the agent's dnsmasq before the
    // filter sees it; anything else addressed to it is dropped.
    //
    // The filter lets out: loopback; what the redirections rewrote to loopback (the filter
    // still sees the interface of the first route lookup, so `-o lo` does not match it);
    // replies to connections made to the twin (the forwarder's); and the gateway's relay and
    // DNS ports. Nothing else, not even to other addresses of the twin's own network.
    s.push_str(&ipv6_drop(&["OUTPUT"]));
    let udp_stream = cfg.udp_upstream.map_or(String::new(), |_| {
        format!(
            "iptables -A RSH_EGRESS_F -d {gw} -p tcp --dport {} -j RETURN; ",
            cfg.udp_relay_port
        )
    });
    let _ = write!(
        s,
        "iptables -N RSH_EGRESS_F; iptables -I OUTPUT 1 -j RSH_EGRESS_F; \
         iptables -A RSH_EGRESS_F -d 127.0.0.11 -j DROP; \
         iptables -A RSH_EGRESS_F -o lo -j RETURN; \
         iptables -A RSH_EGRESS_F -d 127.0.0.0/8 -j RETURN; \
         iptables -A RSH_EGRESS_F -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN; \
         iptables -A RSH_EGRESS_F -d {gw} -p tcp --dport {relay} -j RETURN; \
         iptables -A RSH_EGRESS_F -d {gw} -p tcp --dport 53 -j RETURN; \
         iptables -A RSH_EGRESS_F -d {gw} -p udp --dport 53 -j RETURN; \
         {udp_stream}\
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
    if cfg.udp_upstream.is_some() {
        s.push_str(&udp_relay_script(cfg, plan));
    }
    // Every rule is in: the driver starts the twin when it sees this.
    s.push_str(": > /tmp/rules-ready; ");
    let _ = write!(
        s,
        "( dnsmasq -k --no-ident --no-resolv --no-hosts --cache-size=0 --user=dnsmasq \
         --pid-file=/tmp/dnsmasq.pid --listen-address=127.0.0.1 --bind-interfaces \
         --port={dns} --server={gw}#53; kill -TERM 1 ) & \
         exec haproxy -db -f /tmp/haproxy.cfg"
    );
    s
}

/// Starts the UDP relay and hands it the twin's datagrams. Every step runs only if the one
/// before it succeeded, and the filter is opened last: until then, and if anything fails,
/// datagrams stay dropped. The agent itself goes on either way.
fn udp_relay_script(cfg: &GatewayConfig, plan: &GatewayPlan) -> String {
    let gw = plan.gateway;
    let subnet = plan.subnet;
    let port = cfg.udp_agent_port;
    let stream = cfg.udp_relay_port;
    let mark = UDP_MARK;
    format!(
        "if command -v rsh-udp-relay >/dev/null 2>&1; then \
         {{ ( exec rsh-udp-relay --listen 127.0.0.1:{port} --upstream {gw}:{stream} ) & \
         ip rule add fwmark {mark} lookup {mark} && \
         ip route add local 0.0.0.0/0 dev lo table {mark} && \
         iptables -t mangle -A PREROUTING -i lo -p udp -m mark --mark {mark} \
         -j TPROXY --on-ip 127.0.0.1 --on-port {port} --tproxy-mark {mark} && \
         iptables -t mangle -A OUTPUT -p udp ! --dport 53 ! -d {subnet} \
         -m addrtype ! --dst-type LOCAL,BROADCAST,MULTICAST \
         -m conntrack --ctdir ORIGINAL -j MARK --set-mark {mark} && \
         iptables -I RSH_EGRESS_F 1 -p udp -m mark --mark {mark} -j RETURN; }} \
         || echo 'rsh-udp-relay: setup failed, UDP stays dropped' >&2; \
         else echo 'rsh-udp-relay not in the helper image, UDP stays dropped' >&2; fi; "
    )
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
    s.push_str(&ipv6_drop(&["INPUT", "OUTPUT", "FORWARD"]));
    let (udp_in, udp_out) = cfg
        .udp_upstream
        .map_or((String::new(), String::new()), |udp| {
            (
                format!(
                    "iptables -A INPUT -s {twin} -d {gw} -p tcp --dport {} -j ACCEPT; ",
                    cfg.udp_relay_port
                ),
                format!(
                    "iptables -A OUTPUT -d {} -p tcp --dport {} -j ACCEPT; ",
                    udp.ip(),
                    udp.port()
                ),
            )
        });
    let _ = write!(
        s,
        "iptables -P FORWARD DROP; \
         iptables -A INPUT -i lo -j ACCEPT; \
         iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT; \
         iptables -A INPUT -s {twin} -d {gw} -p tcp --dport {relay} -j ACCEPT; \
         iptables -A INPUT -s {twin} -d {gw} -p udp --dport 53 -j ACCEPT; \
         iptables -A INPUT -s {twin} -d {gw} -p tcp --dport 53 -j ACCEPT; \
         {udp_in}\
         iptables -A INPUT -j DROP; \
         iptables -A OUTPUT -o lo -j ACCEPT; \
         iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT; \
         iptables -A OUTPUT -d {up_ip} -p tcp --dport {up_port} -j ACCEPT; \
         iptables -A OUTPUT -d {dns_ip} -p udp --dport {dns_port} -j ACCEPT; \
         iptables -A OUTPUT -d {dns_ip} -p tcp --dport {dns_port} -j ACCEPT; \
         {udp_out}\
         iptables -A OUTPUT -j DROP; \
         ( dnsmasq -k --no-ident --no-resolv --no-hosts --cache-size=0 --user=dnsmasq \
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

/// The restrictions of the holder of a twin's network namespace: those of a helper, with no
/// capability at all.
pub(crate) fn holder_flags() -> Vec<OsString> {
    helper_flags(16, &[])
}

/// `docker create` arguments of the egress agent, sharing the network namespace of
/// `twin_container` (the namespace's holder).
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

#[cfg(all(test, unix))]
mod tests {
    use std::path::Path;
    use std::process::Command;

    use super::*;

    fn config(udp: bool) -> GatewayConfig {
        let mut v = serde_json::json!({
            "upstream": "10.20.0.5:9000",
            "dns_upstream": "10.20.0.6:53",
        });
        if udp {
            v["udp_upstream"] = serde_json::json!("10.20.0.5:9001");
        }
        serde_json::from_value(v).unwrap()
    }

    fn plan() -> GatewayPlan {
        GatewayPlan {
            subnet: "172.30.0.0/24".parse().unwrap(),
            twin: Ipv4Addr::new(172, 30, 0, 2),
            gateway: Ipv4Addr::new(172, 30, 0, 3),
        }
    }

    /// Runs a helper script against stand-in commands that record their arguments, and fail
    /// when the line contains `fail`. Nothing on this machine is touched: every tool the
    /// script names is a stand-in, `PATH` holds nothing else, and the script's `/tmp` files and
    /// its `kill` of process 1 are rewritten.
    fn run(script: &str, relay_present: bool, fail: Option<&str>) -> Vec<String> {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("log");
        let stubs = dir.path().join("bin");
        std::fs::create_dir(&stubs).unwrap();
        let mut names = vec!["iptables", "ip6tables", "ip", "tc", "haproxy", "dnsmasq"];
        if relay_present {
            names.push("rsh-udp-relay");
        }
        for name in names {
            stub(&stubs.join(name), &log, name, fail);
        }
        assert!(script.contains("kill -TERM 1"));
        let script = script
            .replace("kill -TERM 1", ":")
            .replace("/tmp/", &format!("{}/", dir.path().display()));
        let status = Command::new("/bin/sh")
            .arg("-c")
            // The background processes are waited for, so that their lines are recorded.
            .arg(script.replace("exec haproxy", "wait; exec haproxy"))
            .env_clear()
            .env("PATH", &stubs)
            .env("RSH_TWIN_HAPROXY", "")
            .status()
            .unwrap();
        let lines: Vec<String> = std::fs::read_to_string(&log)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect();
        // A failing step of the agent's base rules stops the script; the relay's never does.
        if fail.is_none_or(|f| !f.contains("RSH_EGRESS_F -j DROP")) {
            assert!(status.success(), "{status}: {lines:#?}");
            assert!(
                lines.iter().any(|l| l.starts_with("haproxy ")),
                "{lines:#?}"
            );
        }
        lines
    }

    fn stub(path: &Path, log: &Path, name: &str, fail: Option<&str>) {
        let test = fail.map_or(String::new(), |f| {
            format!("case \"{name} $*\" in *'{f}'*) exit 1;; esac\n")
        });
        let text = format!("echo \"{name} $*\" >> '{}'\n{test}exit 0\n", log.display());
        crate::driver::write_stub(path, &text);
    }

    const OPENING: &str = "iptables -I RSH_EGRESS_F 1 -p udp -m mark";

    fn position(lines: &[String], part: &str) -> Option<usize> {
        lines.iter().position(|l| l.contains(part))
    }

    #[test]
    fn dockers_resolver_is_closed_before_anything_is_let_through() {
        for udp in [false, true] {
            let agent = agent_script(&config(udp), &plan(), None);
            let lines = run(&agent, true, None);
            let at =
                |part: &str| position(&lines, part).unwrap_or_else(|| panic!("{part}: {lines:#?}"));
            let block = at("-A RSH_EGRESS_F -d 127.0.0.11 -j DROP");
            for later in [
                "-o lo -j RETURN",
                "-d 127.0.0.0/8 -j RETURN",
                "ip route replace",
            ] {
                assert!(block < at(later), "{later}: {lines:#?}");
            }
            // The resolver's port is still redirected to the agent's own, and the version is
            // not told to whoever asks it.
            assert!(at("-t nat -A RSH_EGRESS -p udp --dport 53 -j REDIRECT") > block);
            assert!(at("dnsmasq -k --no-ident ") > 0);
        }
        let gateway = gateway_script(&config(false), &plan());
        assert!(gateway.contains("dnsmasq -k --no-ident "), "{gateway}");
    }

    #[test]
    fn the_helpers_keep_small_logs_and_pull_nothing() {
        let id = TwinId::generate(&rsh_base::SystemEnv::new());
        let limits = ResourceLimits::conservative();
        for args in [
            gateway_args("n", Vec::new(), "u", "i", &config(false), &plan(), &id),
            agent_args("n", Vec::new(), "t", "i", &config(false), &plan(), None),
            shaper_args("n", Vec::new(), "t", "i", &limits),
        ] {
            let joined = args
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join(" ");
            assert!(joined.contains(&HELPER_LOGS.join(" ")), "{joined}");
            assert!(joined.contains("--ulimit core=1:1"), "{joined}");
            assert!(joined.contains("--pull never"), "{joined}");
        }
    }

    #[test]
    fn without_a_datagram_upstream_nothing_about_udp_changes() {
        let agent = agent_script(&config(false), &plan(), None);
        let gateway = gateway_script(&config(false), &plan());
        for text in [
            &agent,
            &gateway,
            &gateway_haproxy(
                &config(false),
                &plan(),
                &TwinId::generate(&rsh_base::SystemEnv::new()),
            ),
        ] {
            for absent in ["udp-relay", "TPROXY", "MARK", "datagrams", "15002", "15054"] {
                assert!(!text.contains(absent), "{absent} in {text}");
            }
        }
        let lines = run(&agent, true, None);
        assert!(position(&lines, "rsh-udp-relay").is_none(), "{lines:#?}");
        assert!(position(&lines, OPENING).is_none(), "{lines:#?}");
    }

    #[test]
    fn the_filter_is_opened_for_datagrams_only_after_every_step() {
        let agent = agent_script(&config(true), &plan(), None);
        let lines = run(&agent, true, None);
        let at =
            |part: &str| position(&lines, part).unwrap_or_else(|| panic!("{part}: {lines:#?}"));
        assert!(
            at("-A RSH_EGRESS_F -d 172.30.0.3 -p tcp --dport 15002 -j RETURN")
                < at("-A RSH_EGRESS_F -j DROP")
        );
        assert!(at("-A RSH_EGRESS_F -j DROP") < at("ip rule add"));
        assert!(at("ip rule add") < at("ip route add local 0.0.0.0/0 dev lo"));
        assert!(at("-j TPROXY --on-ip 127.0.0.1 --on-port 15054") < at("-j MARK"));
        assert!(at("-j MARK") < at(OPENING));
        assert!(at("! -d 172.30.0.0/24") > 0);
        at("rsh-udp-relay --listen 127.0.0.1:15054 --upstream 172.30.0.3:15002");
        // The twin reads the mark and the table (`ip rule`): the plainest value, not ours.
        at("ip rule add fwmark 1 lookup 1");
        at("-j MARK --set-mark 1");
    }

    #[test]
    fn a_missing_relay_or_a_failed_step_leaves_datagrams_dropped() {
        let agent = agent_script(&config(true), &plan(), None);
        let lines = run(&agent, false, None);
        assert!(position(&lines, "ip rule add").is_none(), "{lines:#?}");
        assert!(position(&lines, "MARK").is_none(), "{lines:#?}");
        assert!(position(&lines, OPENING).is_none(), "{lines:#?}");
        for step in ["ip rule add", "ip route add local", "TPROXY", "-j MARK"] {
            let lines = run(&agent, true, Some(step));
            assert!(position(&lines, step).is_some(), "{step}: {lines:#?}");
            assert!(position(&lines, OPENING).is_none(), "{step}: {lines:#?}");
        }
        // The base rules failing stops the agent before any of it.
        let lines = run(&agent, true, Some("RSH_EGRESS_F -j DROP"));
        assert!(position(&lines, "ip route").is_none(), "{lines:#?}");
        assert!(position(&lines, "rsh-udp-relay").is_none(), "{lines:#?}");
    }

    #[test]
    fn the_gateway_accepts_the_tunnel_from_the_twin_only_and_sends_it_one_way() {
        let id = TwinId::generate(&rsh_base::SystemEnv::new());
        let haproxy = gateway_haproxy(&config(true), &plan(), &id);
        assert!(haproxy.contains("frontend datagrams\n    bind 172.30.0.3:15002\n    maxconn 4\n"));
        assert!(haproxy.contains(&format!(
            "unique-id-format {id}\n    default_backend fakenet_datagrams"
        )));
        assert!(haproxy.ends_with(
            "backend fakenet_datagrams\n    server fakenet 10.20.0.5:9001 send-proxy-v2 proxy-v2-options unique-id\n"
        ));
        let script = gateway_script(&config(true), &plan());
        let lines = run(&script, false, None);
        let at =
            |part: &str| position(&lines, part).unwrap_or_else(|| panic!("{part}: {lines:#?}"));
        assert!(
            at("-A INPUT -s 172.30.0.2 -d 172.30.0.3 -p tcp --dport 15002 -j ACCEPT")
                < at("-A INPUT -j DROP")
        );
        assert!(
            at("-A OUTPUT -d 10.20.0.5 -p tcp --dport 9001 -j ACCEPT") < at("-A OUTPUT -j DROP")
        );
    }

    #[test]
    fn datagram_settings_are_checked() {
        config(true).validate().unwrap();
        type Change = fn(&mut GatewayConfig);
        let refused: [Change; 5] = [
            |c| c.udp_upstream = Some(c.upstream),
            |c| c.udp_upstream = Some("[fd00::1]:9001".parse().unwrap()),
            |c| c.udp_upstream = Some("224.0.0.1:9001".parse().unwrap()),
            |c| c.udp_relay_port = c.dns_port,
            |c| c.udp_agent_port = 53,
        ];
        for (i, change) in refused.iter().enumerate() {
            let mut c = config(true);
            change(&mut c);
            assert!(c.validate().is_err(), "case {i}");
        }
    }
}
