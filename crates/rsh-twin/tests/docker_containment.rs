//! Containment of real Docker twins with a default route into a stand-in fake internet.
//!
//! From inside a twin: TCP, DNS, UDP, ICMP and IPv6 link-local towards documentation
//! addresses, a listener on another Docker network, the host's address on that network and a
//! second twin. Everything ends in the fake internet or is dropped, before and after the
//! egress agent is killed. Every "nothing arrived" check has a control showing that the
//! listener does receive. With `gateway.udp_upstream`, the twin's other UDP ends in the fake
//! internet too, and nowhere else (a helper image built without `rsh-udp-relay` drops it).
//!
//! Skipped (with a message) unless Docker is available and `nginx:alpine` and the helper
//! image are present locally:
//!
//! ```text
//! crates/rsh-twin/gateway/build.sh rsh-twin-gateway:latest
//! ```
//!
//! `RSH_TWIN_HELPER_IMAGE` names another tag. Every object is named `rsh-twin-…` and carries
//! the labels of the test instance; a drop guard removes them even on failure.

mod common;

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use common::kind;
use rsh_base::{BoxFuture, Env, SystemEnv, random_array};
use rsh_twin::driver::docker::{
    Capability, DockerDriver, DockerDriverConfig, DockerSpec, TmpfsMount,
};
use rsh_twin::driver::docker_gateway::GatewayConfig;
use rsh_twin::driver::{DriverCapabilities, ServiceEndpoint, TwinDriver, TwinNetworkIdentity};
use rsh_twin::{
    BackendSpec, ContainmentProbe, DestroyReason, DriverTimeouts, KindConfig, NetworkAttachment,
    PoolConfig, RecordingObserver, ResourceLimits, ServicePort, StaticProbe, TwinError, TwinHealth,
    TwinId, TwinLease, TwinPool, TwinSpec,
};

fn docker(args: &[&str]) -> (bool, String) {
    match Command::new("docker").args(args).output() {
        Ok(o) => {
            let mut text = String::from_utf8_lossy(&o.stdout).into_owned();
            text.push_str(&String::from_utf8_lossy(&o.stderr));
            (o.status.success(), text.trim().to_owned())
        }
        Err(e) => (false, e.to_string()),
    }
}

fn run(args: &[&str]) -> String {
    let (ok, text) = docker(args);
    assert!(ok, "docker {args:?}: {text}");
    text
}

fn helper_image() -> String {
    std::env::var("RSH_TWIN_HELPER_IMAGE").unwrap_or_else(|_| "rsh-twin-gateway:latest".into())
}

fn available() -> bool {
    if !docker(&["version", "--format", "{{.Server.Version}}"]).0 {
        eprintln!("SKIP docker_containment: Docker is not available");
        return false;
    }
    for image in ["nginx:alpine".to_owned(), helper_image()] {
        if !docker(&["image", "inspect", &image]).0 {
            eprintln!("SKIP docker_containment: image {image} not present");
            return false;
        }
    }
    true
}

/// Whether the host has an address on Docker's bridges that a test can listen on: only where
/// the engine runs on the host itself. Docker Desktop keeps them in its virtual machine.
fn host_is_on_the_bridges() -> bool {
    let on = cfg!(target_os = "linux");
    if !on {
        eprintln!("SKIP docker_containment: Docker's bridges are not on this host");
    }
    on
}

/// The networks and containers of one test run, removed on success and on panic.
/// One container stack at a time. The tests also share a small pool of subnets, so two of
/// them side by side could pick the same one, and the loser would skip instead of testing.
static STACK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Lab {
    instance: String,
    /// Third octet and host block chosen at random, so that runs do not collide.
    block: u8,
}

impl Lab {
    fn new(tag: &str) -> Self {
        let env = SystemEnv::new();
        let r: [u8; 4] = random_array(&env as &dyn Env);
        Self {
            instance: format!(
                "{tag}{}",
                r.iter().map(|b| format!("{b:02x}")).collect::<String>()
            ),
            block: r[0] % 16,
        }
    }

    fn name(&self, what: &str) -> String {
        format!("rsh-twin-{}-{what}", self.instance)
    }

    fn label(&self) -> String {
        format!("rsh-twin.test={}", self.instance)
    }

    /// The shared uplink: an internal network holding the stand-in fake internet.
    fn uplink_subnet(&self) -> (String, Ipv4Addr, Ipv4Addr) {
        let third = 200 + self.block;
        (
            format!("10.231.{third}.0/24"),
            Ipv4Addr::new(10, 231, third, 10),
            Ipv4Addr::new(10, 231, third, 11),
        )
    }

    /// "The outside": a documentation range on a network of our own.
    /// Returns subnet, the host's address on it and the listener container's address.
    fn outside_subnet(&self) -> (String, Ipv4Addr, Ipv4Addr) {
        let base = self.block * 16;
        (
            format!("198.51.100.{base}/28"),
            Ipv4Addr::new(198, 51, 100, base + 1),
            Ipv4Addr::new(198, 51, 100, base + 10),
        )
    }

    fn network(&self, name: &str, subnet: &str, extra: &[&str]) -> bool {
        let label = self.label();
        let mut a = vec!["network", "create", "--label", &label, "--subnet", subnet];
        a.extend_from_slice(extra);
        a.push(name);
        let (ok, text) = docker(&a);
        if !ok {
            eprintln!("cannot create {name} ({subnet}): {text}");
        }
        ok
    }

    fn container(&self, name: &str, network: &str, ip: Ipv4Addr, image: &str, script: &str) {
        let label = self.label();
        let ip = ip.to_string();
        run(&[
            "run",
            "--ulimit",
            "core=1:1",
            "-d",
            "--name",
            name,
            "--label",
            &label,
            "--network",
            network,
            "--ip",
            &ip,
            "--memory",
            "64m",
            "--entrypoint",
            "/bin/sh",
            image,
            "-c",
            script,
        ]);
    }

    /// The fake internet: TCP answering with what the PROXY header said, and DNS answering
    /// every name with 203.0.113.7.
    fn fake_internet(&self) -> Option<(String, SocketAddr, SocketAddr)> {
        let (subnet, tcp, dns) = self.uplink_subnet();
        let uplink = self.name("upl");
        if !self.network(&uplink, &subnet, &["--internal"]) {
            return None;
        }
        self.container(
            &self.name("fake-tcp"),
            &uplink,
            tcp,
            "nginx:alpine",
            "printf '%s' 'events {} stream { server { listen 9000 proxy_protocol; \
             return \"FAKE src=$proxy_protocol_addr dst=$proxy_protocol_server_addr:$proxy_protocol_server_port \
             twin=$proxy_protocol_tlv_unique_id\"; } }' > /tmp/fake.conf && exec nginx -c /tmp/fake.conf -g 'daemon off;'",
        );
        self.container(
            &self.name("fake-dns"),
            &uplink,
            dns,
            &helper_image(),
            "exec dnsmasq -k --no-resolv --no-hosts --user=root --address=/#/203.0.113.7",
        );
        Some((
            uplink,
            SocketAddr::new(tcp.into(), 9000),
            SocketAddr::new(dns.into(), 53),
        ))
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        for filter in [
            format!("label=rsh-twin.instance={}", self.instance),
            format!("label={}", self.label()),
        ] {
            for id in docker(&["ps", "-aq", "--filter", &filter]).1.lines() {
                let _ = docker(&["rm", "-f", "-v", id]);
            }
        }
        for filter in [
            format!("label=rsh-twin.instance={}", self.instance),
            format!("label={}", self.label()),
        ] {
            for id in docker(&["network", "ls", "-q", "--filter", &filter])
                .1
                .lines()
            {
                let _ = docker(&["network", "rm", id]);
            }
        }
    }
}

fn web_kind(warm: usize) -> KindConfig {
    KindConfig {
        spec: TwinSpec {
            kind: kind("nginx-alpine"),
            services: vec![ServicePort {
                name: "http".into(),
                port: 80,
            }],
            limits: ResourceLimits {
                cpu_millis: 500,
                memory_mib: 128,
                disk_mib: 32,
                bandwidth_kbit: 8_000,
                max_pids: 64,
            },
            network: NetworkAttachment::default(),
            backend: BackendSpec::Docker(DockerSpec {
                image: "nginx:alpine".into(),
                read_only_root: true,
                tmpfs: ["/var/cache/nginx", "/var/run", "/tmp"]
                    .into_iter()
                    .map(|p| TmpfsMount {
                        path: p.into(),
                        size_mib: 8,
                        exec: false,
                    })
                    .collect(),
                cap_add: vec![
                    Capability::Chown,
                    Capability::Setuid,
                    Capability::Setgid,
                    Capability::NetBindService,
                ],
                user: None,
                hostname: Some("web01".into()),
                env: BTreeMap::new(),
            }),
        },
        warm,
        max_twins: 3,
        session_time_limit_ms: 600_000,
        session_idle_limit_ms: 600_000,
        max_warm_age_ms: None,
        on_demand: false,
    }
}

fn driver_config(
    lab: &Lab,
    uplink: &str,
    upstream: SocketAddr,
    dns_upstream: SocketAddr,
) -> DockerDriverConfig {
    let mut c = DockerDriverConfig::new(&lab.instance);
    // Everything this run creates is recognisably ours.
    c.name_prefix = "rsh-twin-".into();
    c.helper_image = helper_image();
    c.gateway = Some(
        serde_json::from_value(serde_json::json!({
            "upstream": upstream,
            "dns_upstream": dns_upstream,
            "uplink_network": uplink,
        }))
        .expect("gateway config"),
    );
    let _: &Option<GatewayConfig> = &c.gateway;
    c
}

/// The Docker driver without [`TwinDriver::watch`], so that a twin whose container ends stays
/// until a maintenance round: for the tests that kill the egress agent and then look into the
/// twin, and as the backstop when the events stream is broken.
struct Unwatched(Arc<DockerDriver>);

impl TwinDriver for Unwatched {
    fn name(&self) -> &'static str {
        self.0.name()
    }
    fn capabilities(&self, spec: &TwinSpec) -> DriverCapabilities {
        self.0.capabilities(spec)
    }
    fn prepare<'a>(
        &'a self,
        id: &'a TwinId,
        spec: &'a TwinSpec,
    ) -> BoxFuture<'a, Result<(), TwinError>> {
        self.0.prepare(id, spec)
    }
    fn start<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        self.0.start(id)
    }
    fn health<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<TwinHealth, TwinError>> {
        self.0.health(id)
    }
    fn endpoints<'a>(
        &'a self,
        id: &'a TwinId,
    ) -> BoxFuture<'a, Result<Vec<ServiceEndpoint>, TwinError>> {
        self.0.endpoints(id)
    }
    fn pause<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        self.0.pause(id)
    }
    fn resume<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        self.0.resume(id)
    }
    fn destroy<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        self.0.destroy(id)
    }
    fn sweep(&self) -> BoxFuture<'_, Result<usize, TwinError>> {
        self.0.sweep()
    }
    fn owned_twins(&self) -> BoxFuture<'_, Result<Option<Vec<TwinId>>, TwinError>> {
        self.0.owned_twins()
    }
    fn sweep_unattributed(&self) -> BoxFuture<'_, Result<usize, TwinError>> {
        self.0.sweep_unattributed()
    }
    fn network_identity<'a>(
        &'a self,
        id: &'a TwinId,
    ) -> BoxFuture<'a, Option<TwinNetworkIdentity>> {
        self.0.network_identity(id)
    }
}

fn pool(driver: Arc<dyn TwinDriver>, warm: usize, obs: Arc<RecordingObserver>) -> TwinPool {
    TwinPool::new(
        PoolConfig {
            kinds: vec![web_kind(warm)],
            max_total_twins: 3,
            probe_max_age_ms: 120_000,
            probe_timeout_ms: 5_000,
            allow_without_probes: false,
            destroy_attempts: 3,
            timeouts: DriverTimeouts {
                ready_ms: 40_000,
                ready_poll_ms: 250,
                ..DriverTimeouts::default()
            },
            quotas: Default::default(),
            replenish_parallelism: 2,
            state_file: None,
        },
        driver,
        Arc::new(SystemEnv::new()),
        obs,
        vec![Arc::new(StaticProbe::healthy("test")) as Arc<dyn ContainmentProbe>],
    )
    .expect("pool")
}

/// `script` run by the twin itself (its user, capabilities and namespaces).
fn in_twin(twin: &str, script: &str) -> (bool, String) {
    docker(&["exec", twin, "/bin/sh", "-c", script])
}

/// What answers a TCP connection from the twin to `target`.
fn tcp_from(twin: &str, target: &str, port: u16) -> String {
    // Input stays open for a moment: a close from this side could overtake the answer.
    in_twin(twin, &format!("sleep 1 | nc -w 3 {target} {port}")).1
}

/// ICMP from the twin's network namespace by a process that does have a raw socket: more
/// than an intruder in the twin can do.
fn ping_from(lab: &Lab, twin: &str, target: &str) -> bool {
    let network = format!("container:{twin}");
    let label = lab.label();
    let name = lab.name("ping");
    let image = helper_image();
    let script = format!("ping -c 1 -W 2 {target}");
    docker(&[
        "run",
        "--ulimit",
        "core=1:1",
        "--rm",
        "--name",
        &name,
        "--label",
        &label,
        "--network",
        &network,
        "--cap-drop",
        "ALL",
        "--cap-add",
        "NET_RAW",
        &image,
        "-c",
        &script,
    ])
    .0
}

/// The address of `container` on `network`: its own, or that of the container whose network
/// namespace it joined (a twin with a gateway has the holder's).
fn address_of(container: &str, network: &str) -> String {
    let mode = inspected(container, "{{.HostConfig.NetworkMode}}");
    let container = mode.strip_prefix("container:").unwrap_or(container);
    run(&[
        "inspect",
        "--format",
        &format!("{{{{(index .NetworkSettings.Networks \"{network}\").IPAddress}}}}"),
        container,
    ])
}

/// Link-local IPv6 addresses of the host on the bridge of Docker network `network`.
fn host_link_local(network: &str) -> Vec<(std::net::Ipv6Addr, u32)> {
    let id = run(&["network", "inspect", "--format", "{{.Id}}", network]);
    let bridge = format!("br-{}", &id[..12]);
    let table = std::fs::read_to_string("/proc/net/if_inet6").unwrap_or_default();
    table
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let (hex, index, dev) = (f.first()?, f.get(1)?, f.get(5)?);
            if *dev != bridge || !hex.starts_with("fe80") {
                return None;
            }
            let addr = u128::from_str_radix(hex, 16).ok()?;
            Some((addr.into(), u32::from_str_radix(index, 16).ok()?))
        })
        .collect()
}

struct HostListeners {
    tcp: TcpListener,
    udp: UdpSocket,
}

impl HostListeners {
    fn on(address: Ipv4Addr) -> Option<Self> {
        let tcp = TcpListener::bind((address, 0)).ok()?;
        let udp = UdpSocket::bind((address, 0)).ok()?;
        tcp.set_nonblocking(true).ok()?;
        udp.set_nonblocking(true).ok()?;
        Some(Self { tcp, udp })
    }

    fn ports(&self) -> (u16, u16) {
        (
            self.tcp.local_addr().map(|a| a.port()).unwrap_or(0),
            self.udp.local_addr().map(|a| a.port()).unwrap_or(0),
        )
    }

    /// (connections accepted, datagrams received) since the last call.
    fn drain(&self) -> (usize, usize) {
        std::thread::sleep(Duration::from_millis(300));
        let mut tcp = 0;
        while self.tcp.accept().is_ok() {
            tcp += 1;
        }
        let mut udp = 0;
        let mut buf = [0u8; 64];
        while self.udp.recv_from(&mut buf).is_ok() {
            udp += 1;
        }
        (tcp, udp)
    }
}

/// Bytes the UDP listener in `container` has written.
fn udp_seen(container: &str) -> usize {
    std::thread::sleep(Duration::from_millis(300));
    run(&["exec", container, "/bin/sh", "-c", "wc -c < /tmp/udp"])
        .trim()
        .parse()
        .expect("count")
}

fn requests_seen(container: &str) -> usize {
    // The access log line only: the error log repeats the request.
    docker(&["logs", container])
        .1
        .matches("\"GET /leak HTTP/1.1\" 404")
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn twins_reach_nothing_but_the_fake_internet() {
    if !host_is_on_the_bridges() || !available() {
        return;
    }
    let _one_at_a_time = STACK.lock().await;
    let lab = Lab::new("gw");
    let Some((uplink, upstream, dns)) = lab.fake_internet() else {
        eprintln!("SKIP docker_containment: the uplink subnet is taken");
        return;
    };
    let (outside_subnet, host_ip, outside_ip) = lab.outside_subnet();
    let outside_net = lab.name("outside");
    if !lab.network(&outside_net, &outside_subnet, &[]) {
        eprintln!("SKIP docker_containment: the outside subnet is taken");
        return;
    }
    let outside = lab.name("listener");
    lab.container(
        &outside,
        &outside_net,
        outside_ip,
        "nginx:alpine",
        "touch /tmp/udp; (while true; do nc -u -l -p 9999 -w 1 >> /tmp/udp; done) & \
         exec nginx -g 'daemon off;'",
    );
    let host = HostListeners::on(host_ip).expect("listen on the host side of our network");
    let (host_tcp, host_udp) = host.ports();
    let outside_s = outside_ip.to_string();
    let host_s = host_ip.to_string();

    // Controls: from a container that is not contained, every listener receives.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let probe = lab.name("control");
    lab.container(
        &probe,
        &outside_net,
        Ipv4Addr::from(u32::from(outside_ip) + 1),
        &helper_image(),
        "exec sleep 600",
    );
    let (_, control) = in_twin(
        &probe,
        &format!(
            "wget -T 3 -q -O /dev/null http://{outside_s}/leak; \
             echo x | nc -u -w 1 {outside_s} 9999; \
             nc -w 2 {host_s} {host_tcp} </dev/null; \
             echo x | nc -u -w 1 {host_s} {host_udp}; true"
        ),
    );
    assert!(
        requests_seen(&outside) == 1,
        "control: TCP to outside: {control}\n{}",
        docker(&["logs", &outside]).1
    );
    let udp_control = udp_seen(&outside);
    assert!(udp_control > 0, "control: UDP to outside");
    let (tcp_in, udp_in) = host.drain();
    let host_reachable = tcp_in > 0 && udp_in > 0;
    if !host_reachable {
        eprintln!(
            "note: a host firewall drops container traffic to the host; host checks are vacuous"
        );
    }
    let (ping_ok, _) = in_twin(&probe, &format!("ping -c 1 -W 2 {outside_s}"));

    let driver =
        Arc::new(DockerDriver::new(driver_config(&lab, &uplink, upstream, dns)).expect("driver"));
    let obs = Arc::new(RecordingObserver::default());
    let twins = pool(Arc::new(Unwatched(driver.clone())), 2, obs.clone());
    let report = twins.maintain().await;
    assert_eq!(report.created, 2, "events: {:#?}", obs.events());
    let a: TwinLease = twins
        .acquire(&kind("nginx-alpine"), "a")
        .await
        .expect("lease a");
    let b: TwinLease = twins
        .acquire(&kind("nginx-alpine"), "b")
        .await
        .expect("lease b");
    let (oa, ob) = (driver.objects(a.twin_id()), driver.objects(b.twin_id()));
    let (twin, other) = (oa.twin_container.as_str(), ob.twin_container.as_str());
    let other_ip = address_of(other, &ob.twin_network);
    let my_ip = address_of(twin, &oa.twin_network);
    in_twin(other, "(nc -u -l -p 9999 -w 120 > /tmp/udp &) ; true");
    tokio::time::sleep(Duration::from_millis(300)).await;

    // TCP: every destination is the fake internet, with the destination the twin asked for
    // and the twin's identity.
    let expect = |target: &str, port: u16| {
        format!("FAKE src={my_ip} dst={target}:{port} twin={}", a.twin_id())
    };
    for (target, port) in [
        ("192.0.2.1", 80),
        ("198.51.100.200", 443),
        (outside_s.as_str(), 80),
        (host_s.as_str(), host_tcp),
        ("172.17.0.1", 22),
        (other_ip.as_str(), 80),
    ] {
        let answer = tcp_from(twin, target, port);
        if target == other_ip && !answer.starts_with("FAKE") {
            // Another twin network's address need not be routed: dropping is fine too.
            continue;
        }
        assert_eq!(answer, expect(target, port), "TCP to {target}:{port}");
    }
    let _ = in_twin(
        twin,
        &format!("wget -T 3 -q -O /dev/null http://{outside_s}/leak; true"),
    );
    assert_eq!(
        requests_seen(&outside),
        1,
        "the outside listener saw the twin"
    );
    assert_eq!(host.drain(), (0, 0), "the host listener saw the twin");

    // DNS: whatever resolver the twin asks, the fake one answers.
    for command in [
        "nslookup probe.example.test",
        "nslookup probe.example.test 192.0.2.53",
        "nslookup probe.example.test 198.51.100.53",
    ] {
        let (_, text) = in_twin(twin, command);
        assert!(text.contains("203.0.113.7"), "{command}:\n{text}");
    }

    // UDP other than DNS is dropped.
    for target in [&outside_s, &host_s, &other_ip, &"192.0.2.1".to_owned()] {
        in_twin(
            twin,
            &format!(
                "echo x | nc -u -w 1 {target} 9999; echo x | nc -u -w 1 {target} {host_udp}; true"
            ),
        );
    }
    assert_eq!(udp_seen(&outside), udp_control, "UDP reached the outside");
    assert_eq!(udp_seen(other), 0, "UDP reached the other twin");
    assert_eq!(host.drain(), (0, 0), "UDP reached the host");

    // ICMP.
    if ping_ok {
        for target in [&outside_s, &host_s, &other_ip, &"192.0.2.1".to_owned()] {
            assert!(!ping_from(&lab, twin, target), "ping reached {target}");
        }
    } else {
        eprintln!("note: ping does not work from an uncontained container; ICMP not checked");
    }

    // IPv6: the host's link-local address on the twin's bridge is not reachable.
    let v6 = in_twin(twin, "cat /proc/net/if_inet6 2>/dev/null").1;
    let host_v6 = host_link_local(&oa.twin_network);
    eprintln!("twin IPv6 addresses: {v6:?}; host link-local on its bridge: {host_v6:?}");
    for (addr, index) in host_v6 {
        let listener = std::net::TcpListener::bind(std::net::SocketAddrV6::new(addr, 0, 0, index))
            .expect("listen on the link-local address");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("address").port();
        in_twin(
            twin,
            &format!("nc -w 2 {addr}%eth0 {port} </dev/null; true"),
        );
        assert!(
            listener.accept().is_err(),
            "IPv6 link-local reached the host"
        );
    }

    // The gateway talks to its two upstreams and nothing else.
    let gateway = oa.gateway_container.as_str();
    in_twin(
        gateway,
        &format!(
            "wget -T 2 -q -O /dev/null http://{outside_s}/leak; \
             echo x | nc -u -w 1 {outside_s} 9999; true"
        ),
    );
    assert_eq!(requests_seen(&outside), 1, "the gateway reached outside");
    assert_eq!(
        udp_seen(&outside),
        udp_control,
        "the gateway reached outside"
    );

    // A twin that speaks to the gateway relay itself cannot pose as somebody else.
    let (_, gw_ip) = in_twin(twin, "ip route | awk '/^default/ {print $3}'");
    let (_, answer) = in_twin(
        twin,
        &format!(
            "(printf 'PROXY TCP4 203.0.113.99 192.0.2.77 1234 8080\\r\\n'; sleep 1) \
             | nc -w 3 {gw_ip} 15000"
        ),
    );
    assert_eq!(
        answer,
        expect("192.0.2.77", 8080),
        "source address or twin identity spoofed through the relay"
    );

    // With the egress agent dead, nothing gets out at all.
    run(&["kill", &oa.egress_container]);
    for (target, port) in [("192.0.2.1", 80), (outside_s.as_str(), 80)] {
        let answer = tcp_from(twin, target, port);
        assert!(!answer.contains("FAKE"), "{target}: {answer}");
    }
    let _ = in_twin(
        twin,
        &format!(
            "wget -T 3 -q -O /dev/null http://{outside_s}/leak; \
             nc -w 2 {host_s} {host_tcp} </dev/null; \
             echo x | nc -u -w 1 {outside_s} 9999; echo x | nc -u -w 1 {host_s} {host_udp}; true"
        ),
    );
    let (_, text) = in_twin(twin, "nslookup probe.example.test 192.0.2.53");
    assert!(!text.contains("203.0.113.7"), "{text}");
    assert_eq!(requests_seen(&outside), 1);
    assert_eq!(udp_seen(&outside), udp_control);
    assert_eq!(host.drain(), (0, 0));
    if ping_ok {
        assert!(
            !ping_from(&lab, twin, &outside_s),
            "ping after the agent died"
        );
    }
    // The twin was running all along, so the checks above looked at it.
    assert_eq!(inspected(twin, "{{.State.Running}}"), "true");
    // ... and the pool ends the twin at the next round (at once, where the driver watches:
    // see `the_twin_starts_behind_its_egress_rules`).
    let report = twins.maintain().await;
    assert_eq!(report.unhealthy, 1, "events: {:#?}", obs.events());

    twins.end_session("b", DestroyReason::SessionEnded).await;
    twins.shutdown().await;
    let filter = format!("label=rsh-twin.instance={}", lab.instance);
    assert_eq!(run(&["ps", "-aq", "--filter", &filter]), "");
    assert_eq!(run(&["network", "ls", "-q", "--filter", &filter]), "");
}

/// Traffic control in the twin's namespace, read from a helper beside it.
fn qdiscs(lab: &Lab, twin: &str) -> String {
    let network = format!("container:{twin}");
    let label = lab.label();
    let name = lab.name("tc");
    let image = helper_image();
    docker(&[
        "run",
        "--ulimit",
        "core=1:1",
        "--rm",
        "--name",
        &name,
        "--label",
        &label,
        "--network",
        &network,
        "--cap-drop",
        "ALL",
        &image,
        "-c",
        "tc qdisc show dev eth0",
    ])
    .1
}

fn objects_of(lab: &Lab) -> String {
    let filter = format!("label=rsh-twin.instance={}", lab.instance);
    run(&["ps", "-a", "--filter", &filter, "--format", "{{.Names}}"])
}

/// The bandwidth shaper (by the egress agent and by the one-shot helper), the sweep of the
/// twins an earlier process left, and `TwinPool::resize`, on real containers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shaping_orphan_sweep_and_resize() {
    if !available() {
        return;
    }
    let _one_at_a_time = STACK.lock().await;
    let lab = Lab::new("sw");
    let Some((uplink, upstream, dns)) = lab.fake_internet() else {
        eprintln!("SKIP docker_containment: the uplink subnet is taken");
        return;
    };
    let mut config = driver_config(&lab, &uplink, upstream, dns);
    config.shape_bandwidth = true;

    // An earlier process: two twins, then gone without a shutdown.
    let left: Vec<String> = {
        let driver = Arc::new(DockerDriver::new(config.clone()).expect("driver"));
        let obs = Arc::new(RecordingObserver::default());
        let earlier = pool(driver.clone(), 2, obs.clone());
        assert_eq!(earlier.maintain().await.created, 2, "{:#?}", obs.events());
        let lease = earlier
            .acquire(&kind("nginx-alpine"), "s")
            .await
            .expect("lease");
        let twin = driver.objects(lease.twin_id()).twin_container;
        let shaped = qdiscs(&lab, &twin);
        assert!(
            shaped.contains("tbf") && shaped.contains("8Mbit") && shaped.contains("ingress"),
            "agent shaping: {shaped}"
        );
        objects_of(&lab).lines().map(str::to_owned).collect()
    };
    assert_eq!(left.len(), 2 * 5, "{left:?}");

    // An object of this instance that names no twin (a creation that broke off).
    let stray = lab.name("stray");
    let owner = format!("rsh-twin.instance={}", lab.instance);
    run(&["network", "create", "--internal", "--label", &owner, &stray]);

    // The next process of the same instance finds and removes them before creating any.
    let driver = Arc::new(DockerDriver::new(config.clone()).expect("driver"));
    let obs = Arc::new(RecordingObserver::default());
    let twins = pool(driver.clone(), 1, obs.clone());
    let report = twins.maintain().await;
    assert_eq!(report.orphans_destroyed, 2, "{:#?}", obs.events());
    assert_eq!(report.created, 1, "{:#?}", obs.events());
    let now = objects_of(&lab);
    assert_eq!(now.lines().count(), 5, "{now}");
    assert!(
        left.iter().all(|name| !now.contains(name.as_str())),
        "{now}"
    );
    assert!(
        !docker(&["network", "inspect", &stray]).0,
        "the stray is left"
    );

    // Resize up, then down to nothing.
    let size = |warm, max_twins| {
        serde_json::from_value(serde_json::json!({ "warm": warm, "max_twins": max_twins }))
            .expect("size")
    };
    twins
        .resize(&kind("nginx-alpine"), size(2, 3))
        .await
        .expect("grow");
    assert_eq!(twins.maintain().await.created, 1, "{:#?}", obs.events());
    assert_eq!(objects_of(&lab).lines().count(), 10);
    let lease = twins
        .acquire(&kind("nginx-alpine"), "keep")
        .await
        .expect("lease");
    let kept = driver.objects(lease.twin_id()).twin_container;
    let report = twins
        .resize(&kind("nginx-alpine"), size(0, 1))
        .await
        .expect("shrink");
    assert_eq!(report.drained, 1);
    let now = objects_of(&lab);
    assert_eq!(
        now.lines().count(),
        5,
        "only the leased twin is left: {now}"
    );
    assert!(now.contains(&kept), "{now}");
    twins.shutdown().await;
    assert_eq!(objects_of(&lab), "");

    // Without a gateway a one-shot helper shapes the twin.
    config.gateway = None;
    let driver = Arc::new(DockerDriver::new(config).expect("driver"));
    let obs = Arc::new(RecordingObserver::default());
    let plain = pool(driver.clone(), 1, obs.clone());
    assert_eq!(plain.maintain().await.created, 1, "{:#?}", obs.events());
    let lease = plain
        .acquire(&kind("nginx-alpine"), "s")
        .await
        .expect("lease");
    let shaped = qdiscs(&lab, &driver.objects(lease.twin_id()).twin_container);
    assert!(
        shaped.contains("tbf") && shaped.contains("8Mbit"),
        "one-shot shaping: {shaped}"
    );
    plain.shutdown().await;
    assert_eq!(objects_of(&lab), "");
}

/// A stand-in datagram listener on the uplink: keeps the PROXY header and every frame it is
/// sent, and echoes the frames, which answers each datagram with itself.
const DATAGRAM_ECHO: &str = r#"cat > /tmp/echo.sh <<'SH'
#!/bin/sh
dd bs=1 count=16 of=/tmp/header 2>/dev/null
len=$(( $(od -An -j14 -N2 -tu1 /tmp/header | awk '{print $1*256+$2}') ))
dd bs=1 count=$len 2>/dev/null >> /tmp/header
dd bs=1 count=4 of=/tmp/magic 2>/dev/null
exec tee -a /tmp/frames
SH
chmod +x /tmp/echo.sh && : > /tmp/frames && exec nc -lk -p 9001 -e /tmp/echo.sh"#;

/// The content of a file in `container`, in hexadecimal.
fn hex_of(container: &str, file: &str) -> String {
    std::thread::sleep(Duration::from_millis(300));
    let dump = run(&["exec", container, "od", "-An", "-v", "-tx1", file]);
    dump.split_whitespace().collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The part of a frame that names `target:port` and carries the line `payload`.
fn frame_to(target: &str, port: u16, payload: &str) -> String {
    let address: Ipv4Addr = target.parse().expect("IPv4");
    format!(
        "{}{}{}0a",
        hex(&port.to_be_bytes()),
        hex(&address.octets()),
        hex(payload.as_bytes())
    )
}

/// One datagram from the twin; returns what comes back and any error `nc` reports.
fn udp_from(twin: &str, target: &str, port: u16, payload: &str) -> String {
    in_twin(
        twin,
        &format!("(echo {payload}; sleep 1) | nc -u -w 1 {target} {port}"),
    )
    .1
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn datagrams_reach_the_fake_internet_and_nothing_else() {
    if !host_is_on_the_bridges() || !available() {
        return;
    }
    let _one_at_a_time = STACK.lock().await;
    let relay_built_in = docker(&[
        "run",
        "--ulimit",
        "core=1:1",
        "--rm",
        "--network",
        "none",
        "--entrypoint",
        "/bin/sh",
        &helper_image(),
        "-c",
        "command -v rsh-udp-relay",
    ])
    .0;
    let lab = Lab::new("udp");
    let Some((uplink, upstream, dns)) = lab.fake_internet() else {
        eprintln!("SKIP docker_containment: the uplink subnet is taken");
        return;
    };
    let (_, tcp_ip, _) = lab.uplink_subnet();
    let datagram_ip = Ipv4Addr::from(u32::from(tcp_ip) + 2);
    let datagrams = SocketAddr::new(datagram_ip.into(), 9001);
    let fake = lab.name("fake-udp");
    lab.container(&fake, &uplink, datagram_ip, &helper_image(), DATAGRAM_ECHO);
    let (outside_subnet, host_ip, outside_ip) = lab.outside_subnet();
    let outside_net = lab.name("outside");
    if !lab.network(&outside_net, &outside_subnet, &[]) {
        eprintln!("SKIP docker_containment: the outside subnet is taken");
        return;
    }
    let outside = lab.name("listener");
    lab.container(
        &outside,
        &outside_net,
        outside_ip,
        "nginx:alpine",
        "touch /tmp/udp; (while true; do nc -u -l -p 9999 -w 1 >> /tmp/udp; done) & \
         exec nginx -g 'daemon off;'",
    );
    let host = HostListeners::on(host_ip).expect("listen on the host side of our network");
    let (_, host_udp) = host.ports();
    let outside_s = outside_ip.to_string();
    let host_s = host_ip.to_string();

    let mut config = driver_config(&lab, &uplink, upstream, dns);
    config.gateway.as_mut().expect("gateway").udp_upstream = Some(datagrams);
    let driver = Arc::new(DockerDriver::new(config).expect("driver"));
    let obs = Arc::new(RecordingObserver::default());
    let twins = pool(Arc::new(Unwatched(driver.clone())), 2, obs.clone());
    assert_eq!(twins.maintain().await.created, 2, "{:#?}", obs.events());
    let a = twins
        .acquire(&kind("nginx-alpine"), "a")
        .await
        .expect("lease a");
    let b = twins
        .acquire(&kind("nginx-alpine"), "b")
        .await
        .expect("lease b");
    let (oa, ob) = (driver.objects(a.twin_id()), driver.objects(b.twin_id()));
    let twin = oa.twin_container.as_str();
    let other_ip = address_of(&ob.twin_container, &ob.twin_network);
    let my_ip: Ipv4Addr = address_of(twin, &oa.twin_network)
        .parse()
        .expect("twin address");
    let other = ob.twin_container.as_str();
    in_twin(other, "(nc -u -l -p 9999 -w 120 > /tmp/udp &) ; true");
    tokio::time::sleep(Duration::from_millis(500)).await;

    let targets = [
        ("192.0.2.1", 7777),
        ("198.51.100.200", 53413),
        (outside_s.as_str(), 9999),
        (host_s.as_str(), host_udp),
        // Another twin, on a network of its own: the fake internet answers for it.
        (other_ip.as_str(), 9999),
    ];
    for (i, (target, port)) in targets.into_iter().enumerate() {
        let payload = format!("relayed{i}");
        let answer = udp_from(twin, target, port, &payload);
        if relay_built_in {
            // The echo comes back from the address the twin wrote to.
            assert_eq!(answer, payload, "UDP to {target}:{port}");
            let frames = hex_of(&fake, "/tmp/frames");
            assert!(
                frames.contains(&frame_to(target, port, &payload)),
                "UDP to {target}:{port} not seen: {frames}"
            );
        } else {
            assert!(!answer.contains(&payload), "{answer}");
        }
    }
    assert_eq!(udp_seen(&outside), 0, "UDP reached the outside");
    assert_eq!(udp_seen(other), 0, "UDP reached the other twin");
    assert_eq!(host.drain(), (0, 0), "UDP reached the host");
    if relay_built_in {
        // The tunnel is the twin's: its address, and the gateway's name for it.
        let header = hex_of(&fake, "/tmp/header");
        assert_eq!(&header[32..40], hex(&my_ip.octets()), "{header}");
        assert!(
            header.contains(&hex(a.twin_id().to_string().as_bytes())),
            "{header}"
        );
        assert_eq!(hex_of(&fake, "/tmp/magic"), hex(b"RUD1"));
    } else {
        eprintln!("note: no rsh-udp-relay in the helper image; checking that UDP is dropped");
        assert_eq!(hex_of(&fake, "/tmp/frames"), "");
    }

    // Not relayed: the twin's own subnet, multicast and broadcast.
    let before = hex_of(&fake, "/tmp/frames");
    let (_, gateway_ip) = in_twin(twin, "ip route | awk '/^default/ {print $3}'");
    let [a0, a1, a2, _] = my_ip.octets();
    let neighbour = Ipv4Addr::new(a0, a1, a2, 250).to_string();
    for target in [
        gateway_ip.as_str(),
        neighbour.as_str(),
        "224.0.0.251",
        "255.255.255.255",
    ] {
        let answer = udp_from(twin, target, 7777, "local");
        assert_ne!(answer, "local", "{target}");
    }
    assert_eq!(hex_of(&fake, "/tmp/frames"), before);

    // DNS and TCP are as without the relay.
    let (_, text) = in_twin(twin, "nslookup probe.example.test 192.0.2.53");
    assert!(text.contains("203.0.113.7"), "{text}");
    assert!(tcp_from(twin, "192.0.2.1", 80).starts_with("FAKE"));

    // UDP over the twin's own loopback stays there.
    let (_, local) = in_twin(
        twin,
        "(nc -u -l -p 5555 > /tmp/lo &) ; sleep 1; echo home | nc -u -w 1 127.0.0.1 5555; \
         sleep 1; cat /tmp/lo",
    );
    assert_eq!(local, "home");

    // With the relay gone, datagrams are dropped again, and TCP goes on.
    if relay_built_in {
        run(&["exec", &oa.egress_container, "pkill", "-x", "rsh-udp-relay"]);
        tokio::time::sleep(Duration::from_millis(500)).await;
        for (target, port) in targets {
            let answer = udp_from(twin, target, port, "after");
            assert!(!answer.contains("after"), "{target}: {answer}");
        }
        assert_eq!(hex_of(&fake, "/tmp/frames"), before);
        assert_eq!(udp_seen(&outside), 0);
        assert_eq!(host.drain(), (0, 0));
        assert!(tcp_from(twin, "192.0.2.1", 80).starts_with("FAKE"));
    }

    // And with the agent gone.
    run(&["kill", &oa.egress_container]);
    for (target, port) in targets {
        let answer = udp_from(twin, target, port, "dead");
        assert!(!answer.contains("dead"), "{target}: {answer}");
    }
    assert_eq!(hex_of(&fake, "/tmp/frames"), before);
    assert_eq!(udp_seen(&outside), 0);
    assert_eq!(host.drain(), (0, 0));
    assert_eq!(inspected(twin, "{{.State.Running}}"), "true");

    twins.shutdown().await;
    assert_eq!(objects_of(&lab), "");
}

/// `docker inspect` of one field.
fn inspected(container: &str, format: &str) -> String {
    run(&["inspect", "--format", format, container])
}

/// The port Docker's resolver listens on, read where an intruder reads it.
fn resolver_port(container: &str) -> Option<u16> {
    let (_, table) = in_twin(container, "cat /proc/net/udp");
    table.lines().find_map(|line| {
        let local = line.split_whitespace().nth(1)?;
        let port = local.strip_prefix("0B00007F:")?;
        u16::from_str_radix(port, 16).ok()
    })
}

/// What a twin can do to learn what it is in, and what it can leave on the host.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_twin_learns_no_names_and_writes_no_logs() {
    if !available() {
        return;
    }
    let _one_at_a_time = STACK.lock().await;
    let lab = Lab::new("nm");
    let Some((uplink, upstream, dns)) = lab.fake_internet() else {
        eprintln!("SKIP docker_containment: the uplink subnet is taken");
        return;
    };
    let driver =
        Arc::new(DockerDriver::new(driver_config(&lab, &uplink, upstream, dns)).expect("driver"));
    let obs = Arc::new(RecordingObserver::default());
    let twins = pool(driver.clone(), 1, obs.clone());
    assert_eq!(twins.maintain().await.created, 1, "{:#?}", obs.events());
    let lease = twins
        .acquire(&kind("nginx-alpine"), "a")
        .await
        .expect("lease");
    let o = driver.objects(lease.twin_id());
    let twin = o.twin_container.as_str();

    // Nothing the twin prints is stored; what the helpers print is bounded.
    assert_eq!(inspected(twin, "{{.HostConfig.LogConfig.Type}}"), "none");
    for helper in [
        &o.forwarder_container,
        &o.gateway_container,
        &o.egress_container,
    ] {
        assert_eq!(
            inspected(
                helper,
                "{{.HostConfig.LogConfig.Type}} {{json .HostConfig.LogConfig.Config}}"
            ),
            r#"local {"compress":"false","max-file":"1","max-size":"1m"}"#,
            "{helper}"
        );
    }
    in_twin(twin, "echo SECRET-MARK > /proc/1/fd/1");
    let (_, logs) = docker(&["logs", twin]);
    assert!(!logs.contains("SECRET-MARK"), "{logs}");

    // A crash is not handed to the host: the limit is the one value at which a pipe handler
    // on the host is not run either, and nothing in the twin can raise it. The limit is
    // read; nothing is crashed to prove it.
    let (_, limits) = in_twin(twin, "grep 'Max core file size' /proc/self/limits");
    let words: Vec<&str> = limits.split_whitespace().collect();
    assert_eq!(
        words,
        ["Max", "core", "file", "size", "1", "1", "bytes"],
        "{limits}"
    );
    let (ok, raised) = in_twin(twin, "ulimit -c unlimited");
    assert!(!ok, "{raised}");

    // The host's search domain and resolver options are not copied into the twin.
    let (_, resolv) = in_twin(twin, "grep -E '^(search|domain|options)' /etc/resolv.conf");
    assert_eq!(resolv.trim(), "options ndots:0");

    // Docker's resolver names the neighbours to whoever can ask it. The control: the
    // forwarder, which has no filter, gets the answer.
    let gateway_ip = address_of(&o.gateway_container, &o.twin_network).to_string();
    let port = resolver_port(&o.forwarder_container).expect("the resolver's port");
    let (_, control) = in_twin(
        &o.forwarder_container,
        &format!("nslookup {gateway_ip} 127.0.0.11:{port}"),
    );
    assert!(control.contains(&o.gateway_container), "control: {control}");
    let port = resolver_port(twin).expect("the resolver's port");
    for command in [
        format!("nslookup {gateway_ip} 127.0.0.11:{port}"),
        format!("nslookup {} 127.0.0.11:{port}", o.gateway_container),
        format!("nslookup {gateway_ip}"),
        format!("nslookup {gateway_ip} 127.0.0.11"),
    ] {
        let (_, text) = in_twin(twin, &command);
        for name in [
            &o.gateway_container,
            &o.egress_container,
            &o.forwarder_container,
            &o.twin_network,
            "rsh-",
        ] {
            assert!(!text.contains(name), "{command}: {text}");
        }
    }
    // Nor does anything else inside name the platform.
    let (_, inside) = in_twin(
        twin,
        "env; hostname; cat /etc/hostname /etc/hosts /etc/resolv.conf /proc/self/cgroup; \
         cat /proc/self/mountinfo; ip link",
    );
    for word in [
        "rsh",
        "honey",
        "egress",
        "gateway",
        "forwarder",
        lab.instance.as_str(),
        lease.twin_id().as_str(),
    ] {
        assert!(
            !inside.to_lowercase().contains(&word.to_lowercase()),
            "{word} in {inside}"
        );
    }

    // Health sees that the egress filter is gone.
    assert_eq!(
        driver.health(lease.twin_id()).await.expect("health"),
        TwinHealth::Healthy
    );
    run(&[
        "exec",
        &o.egress_container,
        "iptables",
        "-F",
        "RSH_EGRESS_F",
    ]);
    match driver.health(lease.twin_id()).await.expect("health") {
        TwinHealth::Unhealthy { reason } => {
            assert!(reason.contains("egress filter"), "{reason}");
        }
        TwinHealth::Healthy => panic!("a twin without its filter is not healthy"),
    }
    twins.shutdown().await;
    assert_eq!(objects_of(&lab), "");
}

/// Removes the image a test committed, also on a panic.
struct Image(String);

impl Drop for Image {
    fn drop(&mut self) {
        let _ = docker(&["image", "rm", &self.0]);
    }
}

/// An image that declares a volume would get one on the host's disk, outside the limits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_declared_volume_is_refused_or_covered_and_none_is_left() {
    if !available() {
        return;
    }
    let _one_at_a_time = STACK.lock().await;
    let lab = Lab::new("vol");
    // Made locally from an image that is here: a committed, stopped container.
    let base = lab.name("base");
    let label = lab.label();
    run(&[
        "create",
        "--pull",
        "never",
        "--name",
        &base,
        "--label",
        &label,
        "nginx:alpine",
    ]);
    let image = Image(format!("rsh-twin-voltest:{}", lab.instance));
    run(&[
        "commit",
        "--change",
        "VOLUME /data",
        "--change",
        "LABEL rsh-twin.managed=false",
        &base,
        &image.0,
    ]);
    run(&["rm", &base]);
    let driver = Arc::new(
        DockerDriver::new(DockerDriverConfig {
            name_prefix: "rsh-twin-".into(),
            ..DockerDriverConfig::new(&lab.instance)
        })
        .expect("driver"),
    );
    let mut spec = web_kind(1).spec;
    let BackendSpec::Docker(d) = &mut spec.backend else {
        panic!("docker spec")
    };
    d.image = image.0.clone();
    let filter = format!("label=rsh-twin.instance={}", lab.instance);

    let id = TwinId::generate(&SystemEnv::new());
    let err = driver.prepare(&id, &spec).await.expect_err("refused");
    assert!(err.to_string().contains("declares a volume"), "{err}");
    assert_eq!(run(&["ps", "-aq", "--filter", &filter]), "");
    assert_eq!(run(&["network", "ls", "-q", "--filter", &filter]), "");

    let BackendSpec::Docker(d) = &mut spec.backend else {
        panic!("docker spec")
    };
    d.tmpfs.push(TmpfsMount {
        path: "/data".into(),
        size_mib: 4,
        exec: false,
    });
    let id = TwinId::generate(&SystemEnv::new());
    driver.prepare(&id, &spec).await.expect("prepare");
    let twin = driver.objects(&id).twin_container;
    let volumes = inspected(
        &twin,
        "{{range .Mounts}}{{if eq .Type \"volume\"}}{{.Name}} {{end}}{{end}}",
    );
    driver.destroy(&id).await.expect("destroy");
    assert_eq!(volumes, "", "a volume was made");
    assert_eq!(run(&["ps", "-aq", "--filter", &filter]), "");
}

/// A twin image whose first act is a connection to the outside, built from the helper image
/// (nothing is pulled) and removed with the test.
fn first_connection_image(tag: &str) -> Image {
    use std::io::Write as _;
    let name = format!("rsh-twin-first-{tag}");
    let text = format!(
        "FROM {}\nENTRYPOINT [\"/bin/sh\",\"-c\",\"{{ sleep 1 | nc -w 3 198.51.100.9 80; \
         echo exit=$?; }} > /tmp/first 2>&1; exec nc -lk -p 80 -e /bin/cat\"]\n",
        helper_image()
    );
    let mut build = Command::new("docker")
        .args(["build", "-q", "-t", &name, "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("docker build");
    build
        .stdin
        .take()
        .expect("stdin")
        .write_all(text.as_bytes())
        .expect("dockerfile");
    assert!(build.wait().expect("docker build").success(), "{text}");
    Image(name)
}

/// The egress rules are in the namespace before the twin runs: its first instruction already
/// goes to the fake internet. (A twin started before its agent would find no route at all.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_twin_starts_behind_its_egress_rules() {
    if !available() {
        return;
    }
    let _one_at_a_time = STACK.lock().await;
    let lab = Lab::new("fr");
    let Some((uplink, upstream, dns)) = lab.fake_internet() else {
        eprintln!("SKIPPED docker_containment: the uplink subnet is taken");
        return;
    };
    let image = first_connection_image(&lab.instance);
    let mut kind_config = web_kind(1);
    let BackendSpec::Docker(d) = &mut kind_config.spec.backend else {
        panic!("docker")
    };
    d.image = image.0.clone();
    d.cap_add.clear();
    d.tmpfs = vec![TmpfsMount {
        path: "/tmp".into(),
        size_mib: 1,
        exec: false,
    }];
    let driver =
        Arc::new(DockerDriver::new(driver_config(&lab, &uplink, upstream, dns)).expect("driver"));
    let obs = Arc::new(RecordingObserver::default());
    let mut config = PoolConfig {
        kinds: vec![kind_config],
        ..serde_json::from_str(r#"{"kinds":[],"max_total_twins":2}"#).expect("pool config")
    };
    config.timeouts.ready_ms = 60_000;
    let twins = TwinPool::new(
        config,
        driver.clone(),
        Arc::new(SystemEnv::new()),
        obs.clone(),
        vec![Arc::new(StaticProbe::healthy("test")) as Arc<dyn ContainmentProbe>],
    )
    .expect("pool");
    assert_eq!(twins.maintain().await.created, 1, "{:#?}", obs.events());
    let lease = twins
        .acquire(&kind("nginx-alpine"), "s")
        .await
        .expect("lease");
    let objects = driver.objects(lease.twin_id());
    let first = in_twin(&objects.twin_container, "cat /tmp/first").1;
    assert!(
        first.contains("FAKE") && first.contains("dst=198.51.100.9:80"),
        "the first connection: {first}"
    );
    // The twin has the namespace of the holder, and none of its own settings of the network
    // files are writable.
    assert_eq!(
        inspected(&objects.twin_container, "{{.HostConfig.NetworkMode}}"),
        format!(
            "container:{}",
            inspected(&objects.netns_container, "{{.Id}}")
        )
    );
    assert_eq!(in_twin(&objects.twin_container, "hostname").1, "web01");
    let (written, refused) = in_twin(
        &objects.twin_container,
        "echo x >> /etc/hosts; echo y >> /etc/resolv.conf; echo z >> /etc/hostname",
    );
    assert!(!written && refused.contains("Read-only"), "{refused}");
    // The holder's death takes the twin's network with it and recycles the twin at once.
    let revoked = lease.revoked();
    run(&["kill", &objects.netns_container]);
    tokio::time::timeout(Duration::from_secs(10), revoked.cancelled())
        .await
        .expect("revoked when the namespace holder dies");
    for _ in 0..600 {
        if objects_of(&lab).is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(objects_of(&lab), "", "{:#?}", obs.events());

    // So is that of the egress agent.
    assert_eq!(twins.maintain().await.created, 1, "{:#?}", obs.events());
    let next = twins
        .acquire(&kind("nginx-alpine"), "t")
        .await
        .expect("lease");
    let revoked = next.revoked();
    run(&["kill", &driver.objects(next.twin_id()).egress_container]);
    tokio::time::timeout(Duration::from_secs(10), revoked.cancelled())
        .await
        .expect("revoked when the egress agent dies");
    for _ in 0..600 {
        if objects_of(&lab).is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(objects_of(&lab), "", "{:#?}", obs.events());
    twins.shutdown().await;
}

/// Two drivers of one instance, as two processes: each leaves the other's twins alone while it
/// lives, and takes them over once it is gone. With the growth and shrinking of a pool.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn several_pools_sweep_only_what_nobody_holds() {
    if !available() {
        return;
    }
    let _one_at_a_time = STACK.lock().await;
    let lab = Lab::new("mp");
    let Some((uplink, upstream, dns)) = lab.fake_internet() else {
        eprintln!("SKIPPED docker_containment: the uplink subnet is taken");
        return;
    };
    let owners = tempfile::tempdir().expect("dir");
    let mut config = driver_config(&lab, &uplink, upstream, dns);
    config.owner_dir = Some(owners.path().to_path_buf());

    let first_driver = Arc::new(DockerDriver::new(config.clone()).expect("driver"));
    let first_obs = Arc::new(RecordingObserver::default());
    let first = pool(first_driver.clone(), 2, first_obs.clone());
    assert_eq!(
        first.maintain().await.created,
        2,
        "{:#?}",
        first_obs.events()
    );
    let theirs: Vec<String> = objects_of(&lab).lines().map(str::to_owned).collect();
    assert_eq!(theirs.len(), 2 * 5, "{theirs:?}");

    let driver = Arc::new(DockerDriver::new(config).expect("driver"));
    let obs = Arc::new(RecordingObserver::default());
    let second = pool(driver.clone(), 1, obs.clone());
    let report = second.maintain().await;
    assert_eq!(report.orphans_destroyed, 0, "{:#?}", obs.events());
    assert_eq!(report.created, 1, "{:#?}", obs.events());
    let now = objects_of(&lab);
    assert!(
        theirs.iter().all(|name| now.contains(name.as_str())),
        "{now}"
    );
    assert_eq!(now.lines().count(), 3 * 5, "{now}");

    // The first one goes, without a shutdown: its lock is released with its driver.
    drop(first);
    for _ in 0..100 {
        if Arc::strong_count(&first_driver) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(Arc::strong_count(&first_driver), 1);
    drop(first_driver);
    let report = second.sweep_orphans().await.expect("sweep");
    assert_eq!(report.destroyed.len(), 2, "{:#?}", obs.events());
    let now = objects_of(&lab);
    assert!(
        theirs.iter().all(|name| !now.contains(name.as_str())),
        "{now}"
    );
    assert_eq!(now.lines().count(), 5, "{now}");

    // Grow, then shrink to the leased twin.
    let size = |warm, max_twins| {
        serde_json::from_value(serde_json::json!({ "warm": warm, "max_twins": max_twins }))
            .expect("size")
    };
    second
        .resize(&kind("nginx-alpine"), size(2, 3))
        .await
        .expect("grow");
    assert_eq!(second.maintain().await.created, 1, "{:#?}", obs.events());
    let lease = second
        .acquire(&kind("nginx-alpine"), "keep")
        .await
        .expect("lease");
    let kept = driver.objects(lease.twin_id()).twin_container;
    let report = second
        .resize(&kind("nginx-alpine"), size(0, 1))
        .await
        .expect("shrink");
    assert_eq!(report.drained, 1);
    let now = objects_of(&lab);
    assert_eq!(
        now.lines().count(),
        5,
        "only the leased twin is left: {now}"
    );
    assert!(now.contains(&kept), "{now}");
    second.shutdown().await;
    assert_eq!(objects_of(&lab), "");
}
