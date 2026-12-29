//! `--check`: validates the configuration, the desired state and every decoy this node
//! would serve (persona, bundles, TLS personas, certificates, HTTP/2 and NTLM personas,
//! service builds) without listening, publishing or starting twins.

use std::path::Path;
use std::sync::Arc;

use rsh_base::Env;
use rsh_bus::jetstream::{NatsAuth, NatsConfig};
use rsh_core::Timestamp;
use rsh_core::fleet::{DesiredState, FleetIssue};
use rsh_profile::MemoryStateStore;
use rsh_recorder::{CheckpointStore, FileCheckpointStore};
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use crate::catalog::Catalog;
use crate::catalog::delivery::Wanted;
use crate::config::{BusKind, NodeConfig, RecorderSink};
use crate::decoy::{BuildInputs, build};
use crate::desired::{DesiredStateManager, read_node_token};
use crate::error::FarmError;
use crate::metrics::Metrics;
use crate::reconcile::{node_stopped, select};
use crate::services::SharedDeps;
use crate::services::registry::Registry;
use crate::shared::handlers::ScriptHandlers;

/// One decoy's check.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct DecoyCheck {
    /// Decoy id.
    pub id: String,
    /// `ok`, `failed` or `skipped`.
    pub status: String,
    /// Why it failed or was skipped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Endpoints it would listen on.
    pub endpoints: Vec<String>,
    /// Surfaces no service serves.
    pub unsupported: Vec<String>,
    /// Service warnings.
    pub warnings: Vec<String>,
}

/// The result of `--check`.
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct CheckReport {
    /// Whether everything checked is usable.
    pub ok: bool,
    /// Configuration errors (fatal).
    pub errors: Vec<String>,
    /// Non-fatal findings.
    pub warnings: Vec<String>,
    /// Desired-state generation checked.
    pub generation: Option<u64>,
    /// Fleet validation findings (`code path: message`).
    pub fleet_issues: Vec<String>,
    /// Per-decoy results.
    pub decoys: Vec<DecoyCheck>,
    /// `frontend.tunnel`, when configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<crate::frontend::tunnel::check::TunnelCheck>,
}

/// Takes what the control plane delivers, as the node would, writing nothing: what the decoys
/// below are built from.
async fn delivered(
    config: &NodeConfig,
    env: &Arc<dyn Env>,
    catalog: &Arc<Catalog>,
    state: &DesiredState,
    issues: &[FleetIssue],
    report: &mut CheckReport,
) {
    let delivery = match crate::node::node_catalogue(config, None, catalog, env) {
        Ok(Some(delivery)) => delivery.read_only(),
        Ok(None) => return,
        Err(e) => {
            report.errors.push(e.to_string());
            return;
        }
    };
    delivery.load_stored().await;
    let (served, _) = select(state, issues, &config.node.name, config.node.assignment);
    delivery.sync(&Wanted::of(served)).await;
    for p in delivery.status().await.problems {
        report
            .warnings
            .push(format!("node catalogue: {} {}: {}", p.kind, p.name, p.code));
    }
}

/// Runs the check.
pub async fn check(config: &NodeConfig, env: Arc<dyn Env>) -> CheckReport {
    let mut report = CheckReport::default();
    if let Err(e) = config.validate() {
        report.errors.push(e.to_string());
        return report;
    }
    if let RecorderSink::S3(s3) = &config.recorder.sink {
        // Credentials readable and client buildable; errors never quote a credential.
        let lookup = |k: &str| std::env::var(k).ok();
        if let Err(e) = crate::objects::s3_store(s3, env.clone(), &lookup) {
            report.errors.push(e.to_string());
        }
    }
    report.errors.extend(start_up(config, &env).await);
    let mgr = match DesiredStateManager::new(
        &config.desired_state,
        config.node.state_dir.as_deref(),
        env.clone(),
    ) {
        Ok(m) => m.for_node(&config.node.name),
        Err(e) => {
            report.errors.push(e.to_string());
            return report;
        }
    };
    let verified = match mgr.fetch_verified().await {
        Ok(v) => v,
        // A missing or refused node token is an error even when a last good copy exists.
        Err(e @ FarmError::NodeToken(_)) => {
            report.errors.push(e.to_string());
            return report;
        }
        Err(e) => match mgr.load_last_good() {
            Ok(Some(v)) => {
                report.warnings.push(format!(
                    "desired state unavailable ({e}); checked the last good one"
                ));
                v
            }
            _ => {
                report.errors.push(format!("desired state: {e}"));
                return report;
            }
        },
    };
    let state = &verified.state;
    report.generation = Some(state.generation);
    let issues = state.validate(Timestamp::now(env.as_ref()));
    report.fleet_issues = issues
        .iter()
        .map(|i| format!("{} {}: {}", i.code.as_str(), i.path, i.message))
        .collect();
    if let Some(r) = node_stopped(state, &config.node.name) {
        report
            .warnings
            .push(format!("the desired state stops this node: {r}"));
    }
    let catalog = match Catalog::new(
        config.catalog.clone(),
        config.node.state_dir.clone(),
        env.clone(),
    ) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            report.errors.push(e.to_string());
            return report;
        }
    };
    delivered(config, &env, &catalog, state, &issues, &mut report).await;
    // Fixed values and the platform minter's files (read, not written: a check never creates
    // key or placement files).
    let honeytokens = {
        let base = crate::shared::honeytokens::NodeHoneytokens::new(&config.honeytokens, None);
        match base
            .clone()
            .with_platform_minter(&config.honeytokens, None, env.clone())
        {
            Ok(h) => h,
            Err(e) => {
                report.errors.push(e.to_string());
                base
            }
        }
    };
    let handlers: Option<Arc<dyn rsh_profile::HandlerHost>> = if config.http.handlers {
        match ScriptHandlers::new(
            rsh_script::HostConfig::default(),
            env.clone(),
            config.http.handler_state.clone(),
        ) {
            Ok(h) => Some(Arc::new(h)),
            Err(e) => {
                report
                    .warnings
                    .push(format!("WASM handler host unavailable: {e}"));
                None
            }
        }
    } else {
        None
    };
    let shared = SharedDeps {
        env: env.clone(),
        state: Arc::new(MemoryStateStore::new(env.clone(), config.state.max_entries)),
        handlers,
        http: config.http.clone(),
        config: Arc::new(config.clone()),
        metrics: Arc::new(Metrics::default()),
        twins: None,
        honeytokens: Arc::new(honeytokens),
        scope: Arc::new(crate::shared::scope::DecoyScope::new()),
    };
    let registry = Registry::builtin();
    let parent = CancellationToken::new();
    let inputs = BuildInputs {
        catalog: &catalog,
        registry: &registry,
        shared: &shared,
        parent: &parent,
    };
    let (served, skipped) = select(state, &issues, &config.node.name, config.node.assignment);
    if let Some(t) = &config.frontend.tunnel {
        let addresses: Vec<std::net::IpAddr> = served
            .iter()
            .flat_map(|d| d.addresses.iter().copied())
            .collect();
        let tc = crate::frontend::tunnel::check::check(
            t,
            &catalog,
            Some(state),
            &addresses,
            env.clone(),
        );
        report
            .errors
            .extend(tc.errors.iter().map(|e| format!("frontend.tunnel: {e}")));
        report.tunnel = Some(tc);
    }
    for (id, why) in skipped {
        report.decoys.push(DecoyCheck {
            id,
            status: "skipped".into(),
            detail: Some(why),
            endpoints: Vec::new(),
            unsupported: Vec::new(),
            warnings: Vec::new(),
        });
    }
    for d in served {
        let id = d.id.to_string();
        match build(d, &inputs) {
            Ok(b) => {
                let mut warnings: Vec<String> = Vec::new();
                for r in &b.routes {
                    for w in r.instance.warnings() {
                        if !warnings.contains(&w) {
                            warnings.push(w);
                        }
                    }
                }
                report.decoys.push(DecoyCheck {
                    id,
                    status: "ok".into(),
                    detail: None,
                    endpoints: b
                        .routes
                        .iter()
                        .map(|r| format!("{} {}", r.endpoint, r.protocol))
                        .collect(),
                    unsupported: b.unsupported.clone(),
                    warnings,
                });
            }
            Err(e) => report.decoys.push(DecoyCheck {
                id,
                status: "failed".into(),
                detail: Some(e.to_string()),
                endpoints: Vec::new(),
                unsupported: Vec::new(),
                warnings: Vec::new(),
            }),
        }
    }
    if let Some(twins) = &config.twins {
        report
            .warnings
            .push("twins are configured; --check does not start the pool or its driver".into());
        match crate::twin::gateway_wiring(twins, config.fakenet.as_ref()) {
            Ok(w) => report.warnings.extend(w),
            Err(e) => report.errors.push(e),
        }
        report
            .errors
            .extend(crate::twin::desired_conflicts(twins, &state.twin_pools));
        let quotas = &twins.pool.quotas;
        if twins.pool.max_total_twins > 1
            && quotas.max_twins_per_source.is_none()
            && quotas.max_twins_per_actor.is_none()
        {
            report.warnings.push(
                "one address can hold every twin of the node: set \
                 twins.pool.quotas.max_twins_per_source or \
                 twins.pool.quotas.max_twins_per_actor"
                    .into(),
            );
        }
        if config.state.actor_key == crate::config::ActorKey::None {
            report.warnings.push(
                "state.actor_key is none: no actor is remembered, so no connection qualifies \
                 for a twin by what earlier ones showed"
                    .into(),
            );
        }
        if matches!(twins.driver, crate::config::TwinDriverConfig::Memory { .. })
            && !state.twin_pools.is_empty()
        {
            report.warnings.push(
                "twins.driver memory is for development: the pools' hypervisor, image, \
                 image_sha256, profile and dressed fields are checked only for kinds in \
                 twins.identities"
                    .into(),
            );
        }
    }
    report.ok = report.errors.is_empty() && report.decoys.iter().all(|d| d.status != "failed");
    report
}

/// Whether the node could make and write `dir`: the nearest part of the path that exists is a
/// directory the user running the check can write in. Nothing is left behind.
fn usable_dir(what: &str, dir: &Path) -> Result<(), String> {
    for at in dir.ancestors() {
        let at = if at.as_os_str().is_empty() {
            Path::new(".")
        } else {
            at
        };
        return match std::fs::metadata(at) {
            Ok(m) if m.is_dir() => {
                let probe = at.join(format!(".rsh-check-{}", std::process::id()));
                match std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&probe)
                {
                    Ok(file) => {
                        drop(file);
                        let _ = std::fs::remove_file(&probe);
                        Ok(())
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
                    Err(e) => Err(format!(
                        "{what}: {}: the user running --check cannot write in {}: {e}",
                        dir.display(),
                        at.display()
                    )),
                }
            }
            Ok(_) => Err(format!(
                "{what}: {}: {} is not a directory",
                dir.display(),
                at.display()
            )),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                continue;
            }
            Err(e) => Err(format!("{what}: {}: {e}", dir.display())),
        };
    }
    Err(format!("{what}: {}: no part of it exists", dir.display()))
}

/// The files the NATS connection reads, read as connecting would, without connecting.
fn nats_files(nats: &NatsConfig) -> Result<(), String> {
    let bad = |what: &str, e: &dyn std::fmt::Display| format!("bus.nats.{what}: {e}");
    let read = |what: &str, path: &Path| match std::fs::read(path) {
        Ok(b) if b.is_empty() => Err(bad(what, &format!("{} is empty", path.display()))),
        Ok(b) => Ok(b),
        Err(e) => Err(bad(what, &format!("{}: {e}", path.display()))),
    };
    if nats.servers.is_empty() {
        return Err(bad("servers", &"no NATS server"));
    }
    nats.jetstream_prefix().map_err(|e| bad("jetstream", &e))?;
    if let Some(prefix) = &nats.inbox_prefix {
        rsh_bus::subject::validate_subject(prefix).map_err(|e| bad("inbox_prefix", &e))?;
    }
    match &nats.auth {
        NatsAuth::None => {}
        NatsAuth::Token { token: secret }
        | NatsAuth::UserPassword {
            password: secret, ..
        }
        | NatsAuth::Nkey { seed: secret } => {
            if secret.resolve().map_err(|e| bad("auth", &e))?.is_empty() {
                return Err(bad("auth", &"the secret is empty"));
            }
        }
        NatsAuth::CredentialsFile { path } => {
            read("auth", path)?;
        }
    }
    if let Some(tls) = &nats.tls {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        for (what, path) in [
            ("tls.ca_file", &tls.ca_file),
            ("tls.client_cert_file", &tls.client_cert_file),
        ] {
            if let Some(path) = path {
                let pem = read(what, path)?;
                if !CertificateDer::pem_slice_iter(&pem).any(|c| c.is_ok()) {
                    return Err(bad(what, &format!("{}: no certificate", path.display())));
                }
            }
        }
        if let Some(path) = &tls.client_key_file {
            let pem = read("tls.client_key_file", path)?;
            if PrivateKeyDer::from_pem_slice(&pem).is_err() {
                return Err(bad(
                    "tls.client_key_file",
                    &format!("{}: no private key", path.display()),
                ));
            }
        }
        if tls.client_cert_file.is_some() != tls.client_key_file.is_some() {
            return Err(bad("tls", &"client certificate and key go together"));
        }
    }
    Ok(())
}

/// What [`crate::node::Node::start`] reads and makes besides what the rest of the check
/// builds: what would make it stop, or leave it unable to work, found without listening,
/// connecting or creating anything.
async fn start_up(config: &NodeConfig, env: &Arc<dyn Env>) -> Vec<String> {
    let mut errors = Vec::new();
    let mut note = |r: Result<(), String>| {
        if let Err(e) = r {
            errors.push(e);
        }
    };
    let state_dir = config.node.state_dir.as_deref();
    if let Some(dir) = state_dir {
        note(usable_dir("node.state_dir", dir));
    }
    match config.spooling() {
        None => note(Err(
            "events need a spool: set node.state_dir or bus.spooling".into(),
        )),
        Some(s) => {
            note(s.validate().map_err(|e| format!("bus.spooling: {e}")));
            note(usable_dir("bus.spooling.spool.dir", &s.spool.dir));
        }
    }
    match &config.recorder.sink {
        RecorderSink::Memory => {}
        RecorderSink::Dir { path, .. } => note(usable_dir("recorder.sink.path", path)),
        RecorderSink::S3(s3) => {
            for dir in [
                s3.spool.dir.clone(),
                s3.spool.dir.join("tmp"),
                s3.spool.dir.join("ready"),
            ] {
                note(usable_dir("recorder.sink.spool.dir", &dir));
            }
        }
    }
    let key = |path: &Path, what: &str| match crate::node::read_key(path, what) {
        Ok(_) => Ok(()),
        // Names the key already.
        Err(e @ FarmError::Config(_)) => Err(e.to_string()),
        Err(e) => Err(format!("{what}: {e}")),
    };
    if let Some(path) = &config.recorder.signing_key_file {
        note(key(path, "recorder signing key"));
    }
    // A sink that keeps nothing across restarts has no chain to continue.
    let checkpoint = config
        .recorder
        .checkpoint_file
        .clone()
        .or_else(|| state_dir.map(|d| d.join("recorder-chain.json")));
    if !matches!(config.recorder.sink, RecorderSink::Memory)
        && let Some(file) = checkpoint
    {
        if let Some(parent) = file.parent() {
            note(usable_dir("recorder.checkpoint_file", parent));
        }
        note(
            FileCheckpointStore::new(file.clone(), false)
                .load()
                .await
                .map(|_| ())
                .map_err(|e| format!("manifest chain checkpoint {}: {e}", file.display())),
        );
    }
    match &config.honeytokens.key_file {
        Some(path) => note(key(path, "honeytoken key")),
        None => {
            if let Some(path) = state_dir.map(|d| d.join(crate::shared::honeytokens::KEY_FILE))
                && path.exists()
            {
                note(key(&path, "honeytoken key"));
            }
        }
    }
    match config.bus.kind {
        // Nothing leaves the process: what start does is what can be done here.
        BusKind::Memory => match crate::node::build_publisher(config, env).await {
            Ok((_, bus)) => note(
                crate::node::build_state(config, env, None, bus.as_ref())
                    .await
                    .map(|_| ())
                    .map_err(|e| e.to_string()),
            ),
            Err(e) => note(Err(e.to_string())),
        },
        BusKind::Nats => {
            if let Some(nats) = &config.bus.nats {
                note(nats_files(nats));
            }
        }
    }
    if let Some(plan) = config.kill_list_plan() {
        note(
            crate::kill_list::source(&plan, &config.desired_state)
                .map(|_| ())
                .map_err(|e| format!("safety.kill_list: {e}")),
        );
        // With no token the list is never heard, and the node stops everything.
        if plan.url.is_some()
            && config.desired_state.url.is_none()
            && let Some(path) = &config.desired_state.token_file
        {
            note(
                read_node_token(path)
                    .map(|_| ())
                    .map_err(|e| format!("safety.kill_list: {e}")),
            );
        }
    }
    if let Some(twins) = &config.twins {
        note(crate::twin::check_start(
            twins,
            config.fakenet.as_ref(),
            env.clone(),
        ));
    }
    errors
}
