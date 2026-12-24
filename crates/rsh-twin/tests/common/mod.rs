//! Shared helpers for the integration tests.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use rsh_base::TestEnv;
use rsh_twin::driver::docker::{DockerSpec, TmpfsMount};
use rsh_twin::{
    BackendSpec, ContainmentProbe, DriverTimeouts, KindConfig, MemoryDriver, NetworkAttachment,
    PoolConfig, RecordingObserver, ResourceLimits, ServicePort, StaticProbe, TwinKind, TwinPool,
    TwinSpec,
};

pub fn kind(name: &str) -> TwinKind {
    TwinKind::new(name).expect("valid kind")
}

pub fn docker_spec(kind_name: &str) -> TwinSpec {
    TwinSpec {
        kind: kind(kind_name),
        services: vec![ServicePort {
            name: "http".into(),
            port: 80,
        }],
        limits: ResourceLimits::conservative(),
        network: NetworkAttachment::default(),
        backend: BackendSpec::Docker(DockerSpec {
            image: "nginx:alpine".into(),
            read_only_root: true,
            tmpfs: vec![TmpfsMount {
                path: "/tmp".into(),
                size_mib: 8,
                exec: false,
            }],
            cap_add: vec![],
            user: None,
            hostname: None,
            env: BTreeMap::new(),
        }),
    }
}

pub fn kind_config(kind_name: &str, warm: usize, max: usize) -> KindConfig {
    KindConfig {
        spec: docker_spec(kind_name),
        warm,
        max_twins: max,
        session_time_limit_ms: 300_000,
        session_idle_limit_ms: 60_000,
        max_warm_age_ms: None,
        on_demand: false,
    }
}

pub fn pool_config(kinds: Vec<KindConfig>, max_total: usize) -> PoolConfig {
    PoolConfig {
        kinds,
        max_total_twins: max_total,
        probe_max_age_ms: 30_000,
        probe_timeout_ms: 1_000,
        allow_without_probes: false,
        destroy_attempts: 2,
        timeouts: DriverTimeouts {
            ready_poll_ms: 10,
            ..DriverTimeouts::default()
        },
        quotas: Default::default(),
        replenish_parallelism: 2,
        state_file: None,
    }
}

pub struct Harness {
    pub pool: TwinPool,
    pub driver: Arc<MemoryDriver>,
    pub env: Arc<TestEnv>,
    pub probe: Arc<StaticProbe>,
    pub obs: Arc<RecordingObserver>,
}

pub fn harness(config: PoolConfig) -> Harness {
    let driver = Arc::new(MemoryDriver::new());
    let env = Arc::new(TestEnv::default());
    let probe = Arc::new(StaticProbe::healthy("containment"));
    let obs = Arc::new(RecordingObserver::default());
    let pool = TwinPool::new(
        config,
        driver.clone(),
        env.clone(),
        obs.clone(),
        vec![probe.clone() as Arc<dyn ContainmentProbe>],
    )
    .expect("pool");
    Harness {
        pool,
        driver,
        env,
        probe,
        obs,
    }
}
