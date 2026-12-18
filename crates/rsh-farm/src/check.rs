//! `--check`: validates the configuration, the desired state and every decoy this node
//! would serve (persona, bundles, TLS personas, certificates, HTTP/2 and NTLM personas,
//! service builds) without listening, publishing or starting twins.

use std::sync::Arc;

use rsh_base::Env;
use rsh_core::Timestamp;
use rsh_profile::MemoryStateStore;
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use crate::catalog::Catalog;
use crate::config::NodeConfig;
use crate::decoy::{BuildInputs, build};
use crate::desired::DesiredStateManager;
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

/// Runs the check.
pub async fn check(config: &NodeConfig, env: Arc<dyn Env>) -> CheckReport {
    let mut report = CheckReport::default();
    if let Err(e) = config.validate() {
        report.errors.push(e.to_string());
        return report;
    }
    if let crate::config::RecorderSink::S3(s3) = &config.recorder.sink {
        // Credentials readable and client buildable; errors never quote a credential.
        let lookup = |k: &str| std::env::var(k).ok();
        if let Err(e) = crate::objects::s3_store(s3, env.clone(), &lookup) {
            report.errors.push(e.to_string());
        }
    }
    let mgr = match DesiredStateManager::new(
        &config.desired_state,
        config.node.state_dir.as_deref(),
        env.clone(),
    ) {
        Ok(m) => m,
        Err(e) => {
            report.errors.push(e.to_string());
            return report;
        }
    };
    let verified = match mgr.fetch_verified().await {
        Ok(v) => v,
        // A missing or refused node token is an error even when a last good copy exists.
        Err(e @ crate::error::FarmError::NodeToken(_)) => {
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
        Ok(c) => c,
        Err(e) => {
            report.errors.push(e.to_string());
            return report;
        }
    };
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
    }
    report.ok = report.errors.is_empty() && report.decoys.iter().all(|d| d.status != "failed");
    report
}
