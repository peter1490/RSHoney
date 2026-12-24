//! Docker integration: an `nginx:alpine` twin on an internal network, relayed in both modes,
//! checked for containment from inside, and verified gone after the session.
//!
//! Skipped (with a message) when Docker is unavailable or `nginx:alpine` is not present
//! locally (`docker pull nginx:alpine`). Every Docker object is named `rsh-twin-…` and carries
//! the label `rsh-twin.instance=<random>`; a drop guard removes them even on failure.

mod common;

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use common::kind;
use rsh_base::{Env, SystemEnv, random_array};
use rsh_twin::driver::docker::{
    Capability, DockerDriver, DockerDriverConfig, DockerSpec, TmpfsMount,
};
use rsh_twin::{
    BackendSpec, ContainmentProbe, DestroyReason, Direction, DriverTimeouts, ExchangeLimits,
    KindConfig, NetworkAttachment, PoolConfig, RecordingObserver, RecordingTap, RelayContext,
    RelayEnd, RelayLimits, ResourceLimits, ServicePort, StaticProbe, TwinDriver, TwinEvent,
    TwinPool, TwinSpec, exchange_with_lease, relay_to_lease,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn docker(args: &[&str]) -> Option<std::process::Output> {
    Command::new("docker").args(args).output().ok()
}

fn docker_ok(args: &[&str]) -> bool {
    docker(args).is_some_and(|o| o.status.success())
}

fn stdout(args: &[&str]) -> String {
    docker(args)
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default()
}

/// Removes every object of this test instance, on success and on panic.
struct Cleanup {
    instance: String,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        let filter = format!("label=rsh-twin.instance={}", self.instance);
        let containers = stdout(&["ps", "-aq", "--filter", &filter]);
        for id in containers.lines().filter(|l| !l.is_empty()) {
            let _ = docker(&["rm", "-f", "-v", id]);
        }
        let networks = stdout(&["network", "ls", "-q", "--filter", &filter]);
        for id in networks.lines().filter(|l| !l.is_empty()) {
            let _ = docker(&["network", "rm", id]);
        }
    }
}

fn nginx_kind() -> KindConfig {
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
            network: NetworkAttachment {
                // A fake-internet resolver address (documentation range: nothing answers).
                dns_servers: vec!["192.0.2.53".parse().expect("ip")],
                ..Default::default()
            },
            backend: BackendSpec::Docker(DockerSpec {
                image: "nginx:alpine".into(),
                read_only_root: true,
                tmpfs: vec![
                    TmpfsMount {
                        path: "/var/cache/nginx".into(),
                        size_mib: 16,
                        exec: false,
                    },
                    TmpfsMount {
                        path: "/var/run".into(),
                        size_mib: 1,
                        exec: false,
                    },
                    TmpfsMount {
                        path: "/tmp".into(),
                        size_mib: 8,
                        exec: false,
                    },
                ],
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
        warm: 1,
        max_twins: 2,
        session_time_limit_ms: 600_000,
        session_idle_limit_ms: 120_000,
        max_warm_age_ms: None,
        on_demand: false,
    }
}

const REQUEST: &[u8] =
    b"GET / HTTP/1.1\r\nHost: web01\r\nUser-Agent: rsh-twin-test\r\nConnection: close\r\n\r\n";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nginx_twin_on_internal_network() {
    if !docker_ok(&["version", "--format", "{{.Server.Version}}"]) {
        eprintln!("SKIP docker_integration: Docker is not available");
        return;
    }
    if !docker_ok(&["image", "inspect", "nginx:alpine"]) {
        eprintln!(
            "SKIP docker_integration: image nginx:alpine not present (docker pull nginx:alpine)"
        );
        return;
    }
    let env = Arc::new(SystemEnv::new());
    let tag: [u8; 4] = random_array(env.as_ref() as &dyn Env);
    let instance = format!(
        "it{}",
        tag.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    let _cleanup = Cleanup {
        instance: instance.clone(),
    };

    let mut config = DockerDriverConfig::new(&instance);
    // Everything this run creates is recognisably ours.
    config.name_prefix = "rsh-twin-".into();
    let driver = Arc::new(DockerDriver::new(config).expect("driver"));
    let obs = Arc::new(RecordingObserver::default());
    let pool = TwinPool::new(
        PoolConfig {
            kinds: vec![nginx_kind()],
            max_total_twins: 2,
            probe_max_age_ms: 60_000,
            probe_timeout_ms: 5_000,
            allow_without_probes: false,
            destroy_attempts: 3,
            timeouts: DriverTimeouts {
                ready_ms: 30_000,
                ready_poll_ms: 250,
                ..DriverTimeouts::default()
            },
            quotas: Default::default(),
            replenish_parallelism: 2,
            state_file: None,
        },
        driver.clone(),
        env.clone(),
        obs.clone(),
        vec![Arc::new(StaticProbe::healthy("test")) as Arc<dyn ContainmentProbe>],
    )
    .expect("pool");

    // Warm pool: one twin created ahead of demand.
    let report = pool.maintain().await;
    assert_eq!(report.created, 1, "events: {:#?}", obs.events());

    let lease = pool
        .acquire(&kind("nginx-alpine"), "ses_docker")
        .await
        .expect("lease");
    let objects = driver.objects(lease.twin_id());
    let endpoint = lease.endpoint("http").expect("endpoint");
    assert!(endpoint.ip().is_loopback(), "{endpoint}");

    // Exchange mode.
    let tap = Arc::new(RecordingTap::new(1 << 20));
    let ctx = RelayContext::for_lease(&lease, "http", env.clone(), tap.clone(), obs.clone());
    let ex = exchange_with_lease(
        &lease,
        "http",
        REQUEST,
        &ctx,
        &ExchangeLimits {
            max_request_bytes: 4096,
            max_response_bytes: 1 << 20,
            connect_timeout_ms: 5_000,
            write_timeout_ms: 5_000,
            first_byte_timeout_ms: 5_000,
            quiet_ms: 2_000,
            total_timeout_ms: 10_000,
            chunk_size: 4096,
            half_close_after_request: false,
        },
        None,
    )
    .await
    .expect("exchange");
    let text = String::from_utf8_lossy(&ex.response);
    assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
    assert!(text.contains("Server: nginx"), "{text}");
    assert!(ex.first_byte_after.is_some());
    assert_eq!(tap.bytes(Direction::ToTwin), REQUEST);

    // Stream mode.
    let (mut attacker, attacker_side) = tokio::io::duplex(1 << 16);
    let relay = {
        let lease = lease.clone();
        let ctx = ctx.clone();
        tokio::spawn(async move {
            relay_to_lease(
                attacker_side,
                &lease,
                "http",
                &ctx,
                &RelayLimits {
                    max_duration_ms: 20_000,
                    idle_timeout_ms: 5_000,
                    max_bytes_to_twin: 1 << 20,
                    max_bytes_from_twin: 1 << 20,
                    chunk_size: 4096,
                    connect_timeout_ms: 5_000,
                    shutdown_timeout_ms: 1_000,
                    bandwidth_bytes_per_sec: None,
                },
            )
            .await
        })
    };
    attacker.write_all(REQUEST).await.expect("write");
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), attacker.read_to_end(&mut response))
        .await
        .expect("response in time")
        .expect("read");
    drop(attacker);
    let summary = relay.await.expect("join").expect("relay");
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
    assert!(
        matches!(summary.end, RelayEnd::Closed | RelayEnd::Error { .. }),
        "{summary:?}"
    );
    assert_eq!(summary.bytes_to_twin, REQUEST.len() as u64);

    // Containment, checked from inside the twin.
    let route = stdout(&["exec", &objects.twin_container, "cat", "/proc/net/route"]);
    assert!(
        !route
            .lines()
            .skip(1)
            .any(|l| l.split_whitespace().nth(1) == Some("00000000")),
        "twin has a default route:\n{route}"
    );
    for target in [
        "http://1.1.1.1/",
        "http://8.8.8.8:53/",
        "http://host.docker.internal/",
    ] {
        let out = docker(&[
            "exec",
            &objects.twin_container,
            "wget",
            "-T",
            "3",
            "-q",
            "-O",
            "/dev/null",
            target,
        ])
        .expect("exec");
        assert!(!out.status.success(), "twin reached {target}");
    }
    let resolv = stdout(&["exec", &objects.twin_container, "cat", "/etc/resolv.conf"]);
    assert!(
        resolv.contains("192.0.2.53"),
        "configured resolver missing:\n{resolv}"
    );
    // The forwarder's listener is not reachable from the twin network.
    let fwd_ip = stdout(&[
        "inspect",
        "--format",
        &format!(
            "{{{{(index .NetworkSettings.Networks \"{}\").IPAddress}}}}",
            objects.twin_network
        ),
        &objects.forwarder_container,
    ]);
    assert!(!fwd_ip.is_empty());
    let out = docker(&[
        "exec",
        &objects.twin_container,
        "wget",
        "-T",
        "3",
        "-q",
        "-O",
        "/dev/null",
        &format!("http://{fwd_ip}:20000/"),
    ])
    .expect("exec");
    assert!(!out.status.success(), "twin reached the forwarder listener");
    // Hardening flags as applied by Docker.
    let host_config = stdout(&[
        "inspect",
        "--format",
        "{{.HostConfig.ReadonlyRootfs}} {{.HostConfig.Privileged}} {{json .HostConfig.CapDrop}} {{json .HostConfig.Binds}} {{.HostConfig.Memory}}",
        &objects.twin_container,
    ]);
    assert_eq!(host_config, "true false [\"ALL\"] null 134217728");
    let internal = stdout(&[
        "network",
        "inspect",
        "--format",
        "{{.Internal}}",
        &objects.twin_network,
    ]);
    assert_eq!(internal, "true");

    // Pause and resume.
    driver.pause(lease.twin_id()).await.expect("pause");
    assert_eq!(
        stdout(&[
            "inspect",
            "--format",
            "{{.State.Paused}}",
            &objects.twin_container
        ]),
        "true"
    );
    driver.resume(lease.twin_id()).await.expect("resume");

    // End of session: the twin and its networks are gone.
    let twin_id = lease.twin_id().clone();
    pool.end_session("ses_docker", DestroyReason::SessionEnded)
        .await;
    let filter = format!("label=rsh-twin.twin={twin_id}");
    assert_eq!(stdout(&["ps", "-aq", "--filter", &filter]), "");
    assert_eq!(stdout(&["network", "ls", "-q", "--filter", &filter]), "");
    for name in [&objects.twin_container, &objects.forwarder_container] {
        assert!(
            !docker_ok(&["container", "inspect", name]),
            "{name} still exists"
        );
    }
    for name in [&objects.twin_network, &objects.access_network] {
        assert!(
            !docker_ok(&["network", "inspect", name]),
            "{name} still exists"
        );
    }
    assert_eq!(
        obs.count(|e| matches!(
            e,
            TwinEvent::TwinDestroyed {
                reason: DestroyReason::SessionEnded,
                ..
            }
        )),
        1
    );

    // Shutdown and sweep leave nothing behind for this instance.
    pool.shutdown().await;
    driver.sweep().await.expect("sweep");
    let instance_filter = format!("label=rsh-twin.instance={instance}");
    assert_eq!(stdout(&["ps", "-aq", "--filter", &instance_filter]), "");
    assert_eq!(
        stdout(&["network", "ls", "-q", "--filter", &instance_filter]),
        ""
    );
}
