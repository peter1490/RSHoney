//! `rsh-api`: the control-plane API server.
//!
//! Configuration: a TOML file (`--config`, `RSH_API_CONFIG`), then the `RSH_*` variables of
//! `deploy/dev/README.md`, then flags (see [`rsh_api::deploy`]). Secrets may come from files
//! and always print as `[redacted]`.
//!
//! * default: serve on PostgreSQL, ClickHouse and S3 (refuses to start when a schema is behind:
//!   run `--migrate` first);
//! * `--check`: validate the configuration, print it (secrets redacted) and probe every store
//!   and the identity provider read-only; exit 1 when something is wrong;
//! * `--migrate`: apply the PostgreSQL migrations and the ClickHouse schema, create missing
//!   buckets, then exit;
//! * `--dev-memory-stores`: serve on `rsh-store`'s in-memory doubles (nothing persists);
//!   refused unless asked.
//! * `--print-signing-key`: print the key id and public key of `[signing] key_file` as JSON
//!   (what nodes pin in `desired_state.trusted_keys`), then exit;
//! * `--print-openapi`: print the OpenAPI document of this build (what `schemas/openapi.json`
//!   holds), then exit;
//! * `--dev-api-key-file <path>`: development only (`--dev-memory-stores` or `RSH_API_DEV=1`):
//!   mint an API key at start-up and write its token to `<path>`, owner-only
//!   ([`rsh_api::dev`]).
//!
//! What has no adapter is never faked ([`rsh_api::inventory`]): unless the server runs on
//! in-memory stores, a capability nothing real stands behind answers `not_configured`, and
//! each is logged at start. Outside development the server also needs `[sealing] key_file` and
//! `[signing] key_file`, and refuses to start on any other in-memory stand-in.
//!
//! `/healthz` is liveness; `/readyz` reports the identity provider keys, the audit log and the
//! `health()` of every store. SIGTERM or Ctrl-C stop accepting, then drain in-flight requests.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use rsh_api::ApiBuilder;
use rsh_api::auth::fetch::ReqwestFetcher;
use rsh_api::auth::oidc::{OidcConfig, OidcVerifier, parse_role_map};
use rsh_api::backend::StoreBackend;
use rsh_api::deploy::{DeployConfig, OpenStores};
use rsh_api::inventory::{PortClass, StandInPolicy};
use rsh_base::{Env, SystemEnv};
use tokio_util::sync::CancellationToken;

/// Command line (the variables of `rsh_api::deploy::ENV_VARS` override the file; flags
/// override both).
#[derive(Parser, Debug)]
#[command(name = "rsh-api", version, about = "RSHoney control-plane API")]
struct Args {
    /// Configuration file (TOML).
    #[arg(long, env = "RSH_API_CONFIG")]
    config: Option<PathBuf>,
    /// Validate the configuration and probe the stores read-only, then exit.
    #[arg(long, conflicts_with = "migrate")]
    check: bool,
    /// Apply the store schemas (PostgreSQL migrations, ClickHouse tables, buckets), then exit.
    #[arg(long)]
    migrate: bool,
    /// Serve on in-memory stores: nothing persists (development only).
    #[arg(long)]
    dev_memory_stores: bool,
    /// Development only: mint an API key at start-up and write its token to this file,
    /// owner-only (refused unless `--dev-memory-stores` or `RSH_API_DEV=1`).
    #[arg(long)]
    dev_api_key_file: Option<PathBuf>,
    /// Address to listen on (overrides `RSH_API_LISTEN` and the file).
    #[arg(long)]
    listen: Option<std::net::SocketAddr>,
    /// Print the key id and public key of `[signing] key_file` as JSON, then exit.
    #[arg(long, conflicts_with_all = ["check", "migrate"])]
    print_signing_key: bool,
    /// Print the OpenAPI document of this build (`schemas/openapi.json`), then exit.
    #[arg(long, conflicts_with_all = ["check", "migrate", "print_signing_key"])]
    print_openapi: bool,
}

fn init_logs(format: &str) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    if format == "text" {
        builder.init();
    } else {
        builder.json().flatten_event(true).init();
    }
}

/// How long the process waits for retention once the server has returned: a little more than a
/// pass allows itself, and below the grace period of compose (10 s) when no request is in
/// flight.
const RETENTION_STOP: std::time::Duration = std::time::Duration::from_secs(9);

async fn shutdown_signal() {
    let ctrl_c = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = term => {}
    }
    tracing::info!("shutdown requested");
}

fn load(args: &Args) -> Result<DeployConfig, String> {
    let mut cfg = match &args.config {
        Some(p) => DeployConfig::from_file(p).map_err(|e| e.to_string())?,
        None => DeployConfig::default(),
    };
    cfg.apply_env(&DeployConfig::process_env())
        .map_err(|e| e.to_string())?;
    if let Some(l) = args.listen {
        cfg.api.listen = l;
    }
    if args.dev_memory_stores {
        cfg.dev.memory_stores = true;
    }
    if let Some(p) = &args.dev_api_key_file {
        cfg.dev.api_key_file = Some(p.clone());
    }
    if args.print_signing_key {
        // Public key material only: no store, identity provider or secret is needed.
        return Ok(cfg);
    }
    cfg.resolve_secrets().map_err(|e| e.to_string())?;
    cfg.validate().map_err(|e| e.to_string())?;
    Ok(cfg)
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let args = Args::parse();
    if args.print_openapi {
        return match print_openapi() {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("rsh-api: {e}");
                std::process::ExitCode::from(2)
            }
        };
    }
    let cfg = match load(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("rsh-api: {e}");
            return std::process::ExitCode::from(2);
        }
    };
    init_logs(&cfg.api.log_format);
    if args.print_signing_key {
        return match print_signing_key(&cfg) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("rsh-api: {e}");
                std::process::ExitCode::from(2)
            }
        };
    }
    let result = if args.check {
        check(&cfg).await
    } else if args.migrate {
        migrate(&cfg).await
    } else {
        serve(cfg).await
    };
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "rsh-api stopped");
            eprintln!("rsh-api: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// The OpenAPI document, exactly as `schemas/openapi.json` holds it.
fn print_openapi() -> Result<(), String> {
    use std::io::Write as _;
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let app = ApiBuilder::new(env, rsh_api::ApiConfig::default())
        .build()
        .map_err(|e| format!("the application does not assemble: {e}"))?;
    let doc = rsh_api::contract::openapi::render(app.state().contract());
    std::io::stdout()
        .write_all(doc.as_bytes())
        .map_err(|e| format!("stdout: {e}"))
}

/// `{"key_id": …, "public_key": …}` of the configured signing key (public material only).
fn print_signing_key(cfg: &DeployConfig) -> Result<(), String> {
    use rsh_api::modules::fleet::model::Signer as _;
    let signer =
        cfg.signing.signer().map_err(|e| e.to_string())?.ok_or(
            "no signing key configured: set [signing] key_file or RSH_API_SIGNING_KEY_FILE",
        )?;
    println!(
        "{}",
        serde_json::json!({"key_id": signer.key_id(), "public_key": signer.public_key_hex()})
    );
    Ok(())
}

fn oidc_verifier(
    cfg: &DeployConfig,
    env: Arc<dyn Env>,
) -> Result<Option<Arc<OidcVerifier>>, String> {
    let Some(o) = &cfg.oidc else {
        return Ok(None);
    };
    let mut c = OidcConfig::new(&o.issuer, &o.audience);
    c.groups_claim = o.groups_claim.clone();
    c.console_client_id = o.console_client_id.clone();
    c.cli_client_id = o.cli_client_id.clone();
    if let Some(map) = &o.role_map {
        c.role_map = parse_role_map(map).map_err(|e| format!("oidc.role_map: {e}"))?;
    }
    let fetcher = ReqwestFetcher::new(Duration::from_secs(10)).map_err(|e| e.to_string())?;
    Ok(Some(Arc::new(OidcVerifier::new(c, Arc::new(fetcher), env))))
}

fn open(cfg: &DeployConfig, env: Arc<dyn Env>) -> Result<Option<OpenStores>, String> {
    match &cfg.stores {
        Some(s) => OpenStores::open(s, env.clone(), env)
            .map(Some)
            .map_err(|e| e.to_string()),
        None => Ok(None),
    }
}

async fn check(cfg: &DeployConfig) -> Result<(), String> {
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    println!(
        "# effective configuration (secrets redacted)\n{}",
        cfg.redacted()
    );
    let mut failed = Vec::new();
    match cfg.delivery.delivery(env.clone()) {
        Ok(Some(_)) => println!("ok   delivery"),
        Ok(None) => println!("ok   delivery: switched off"),
        Err(e) => {
            println!("FAIL delivery: {e}");
            failed.push("delivery".into());
        }
    }
    match cfg.detection.repository() {
        Ok(Some(_)) => println!("ok   rule export directory"),
        Ok(None) => println!("ok   rule export directory: none (rules cannot be exported)"),
        Err(e) => {
            println!("FAIL rule export directory: {e}");
            failed.push("detection".into());
        }
    }
    let keys = [
        (
            "sealing key file",
            cfg.sealing.secret_box(env.clone()).map(|k| k.is_some()),
        ),
        (
            "signing key file",
            cfg.signing.signer().map(|k| k.is_some()),
        ),
    ];
    for (name, key) in keys {
        match key {
            Ok(true) => println!("ok   {name}"),
            Ok(false) if cfg.dev.stand_ins() == StandInPolicy::Production => {
                println!("FAIL {name}: not configured");
                failed.push(name.into());
            }
            Ok(false) => println!("ok   {name}: none (development)"),
            Err(e) => {
                println!("FAIL {name}: {e}");
                failed.push(name.into());
            }
        }
    }
    if let Some(stores) = open(cfg, env.clone())? {
        for (name, h) in stores.health().await {
            let ok = h.is_healthy();
            println!(
                "{} {name}: reachable={} schema_current={} latency_ms={}{}",
                if ok { "ok  " } else { "FAIL" },
                h.reachable,
                h.schema_current,
                h.latency_ms,
                h.detail.map(|d| format!(" ({d})")).unwrap_or_default()
            );
            if !ok {
                failed.push(name);
            }
        }
    } else {
        println!("ok   stores: in-memory doubles (development)");
    }
    if let Some(oidc) = oidc_verifier(cfg, env)? {
        match oidc.refresh().await {
            Ok(_) => println!("ok   identity provider keys"),
            Err(e) => {
                println!("FAIL identity provider keys: {e}");
                failed.push("oidc".into());
            }
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!("not ready: {}", failed.join(", ")))
    }
}

async fn migrate(cfg: &DeployConfig) -> Result<(), String> {
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let Some(stores) = open(cfg, env)? else {
        return Err("--migrate needs real stores (the in-memory doubles have no schema)".into());
    };
    for line in stores.migrate().await.map_err(|e| e.to_string())? {
        tracing::info!(step = %line, "migrated");
        println!("{line}");
    }
    Ok(())
}

/// Says at start what only has an in-memory stand-in, and what that means.
fn log_inventory(app: &rsh_api::App) {
    for port in app.state().inventory().iter().filter(|p| p.is_stand_in()) {
        match (port.unconfigured, port.class) {
            (Some(c), _) => tracing::warn!(
                capability = c.name,
                port = port.port,
                "not configured: answers not_configured"
            ),
            (None, Some(PortClass::Reviewed(why))) => {
                tracing::info!(port = port.port, why, "reviewed stand-in")
            }
            (None, _) => tracing::warn!(
                port = port.port,
                "in-memory stand-in: what it holds is lost on exit"
            ),
        }
    }
}

async fn serve(cfg: DeployConfig) -> Result<(), String> {
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let config = cfg.api_config();
    let limits = cfg.limits.backend_limits();
    let backend = match open(&cfg, env.clone())? {
        Some(stores) => {
            for (name, h) in stores.health().await {
                if h.reachable && !h.schema_current {
                    return Err(format!(
                        "{name}: schema is not current; run `rsh-api --migrate` first"
                    ));
                }
                if !h.reachable {
                    tracing::warn!(store = %name, "store unreachable at start; readiness reports it until it answers");
                }
            }
            Arc::new(stores.backend(env.clone(), limits))
        }
        None => {
            tracing::warn!(
                "development wiring: rsh-store's in-memory doubles and an ephemeral signing \
                 key; everything is lost on exit"
            );
            Arc::new(StoreBackend::memory(env.clone()))
        }
    };
    let mut builder =
        backend.install_engines(backend.install(ApiBuilder::new(env.clone(), config.clone())));
    let stand_ins = cfg.dev.stand_ins();
    match cfg
        .sealing
        .secret_box(env.clone())
        .map_err(|e| e.to_string())?
    {
        Some(sbox) => {
            tracing::info!(keys = %sbox.key_ids().join(", "), "stored secrets are sealed with the keys of the key file");
            builder = builder.with_port::<dyn rsh_core::ports::SecretBox>(Arc::new(sbox));
        }
        None if stand_ins == StandInPolicy::Production => {
            return Err(
                "no sealing key: set [sealing] key_file (or RSH_API_SEALING_KEY_FILE); \
                 without it, stored honeytoken values, webhook and integration secrets could not \
                 be read after a restart"
                    .into(),
            );
        }
        None => tracing::warn!(
            "no [sealing] key_file: stored secrets are sealed with a key drawn now and cannot be \
             read once this process ends"
        ),
    }
    match cfg.signing.signer().map_err(|e| e.to_string())? {
        Some(signer) => {
            use rsh_api::modules::fleet::model::Signer as _;
            tracing::info!(key_id = %signer.key_id(), "desired-state signing key loaded from its file");
            builder = builder.with_port::<dyn rsh_api::modules::fleet::model::Signer>(
                std::sync::Arc::new(signer),
            );
        }
        None if stand_ins == StandInPolicy::Production => {
            return Err(
                "no signing key: set [signing] key_file (or RSH_API_SIGNING_KEY_FILE); nodes \
                 pin the key that signs what they pull"
                    .into(),
            );
        }
        None => tracing::warn!(
            "no [signing] key_file: documents for nodes are signed with a key drawn now, and \
             what this process publishes stops verifying on the nodes once it restarts"
        ),
    }
    match cfg
        .honeytokens
        .minter(env.clone())
        .map_err(|e| e.to_string())?
    {
        Some(minter) => {
            tracing::info!("honeytokens minted with rsh-honeytoken from the configured keyring");
            builder = builder.with_port::<dyn rsh_api::modules::honeytokens::model::TokenMinter>(
                std::sync::Arc::new(minter),
            );
        }
        None => tracing::warn!(
            "no [honeytokens] keyring_file and kinds_file: honeytokens get synthetic development \
             values the pipeline never recognises"
        ),
    }
    match cfg
        .delivery
        .delivery(env.clone())
        .map_err(|e| e.to_string())?
    {
        Some(delivery) => {
            if delivery.notifications.is_none() {
                tracing::warn!(
                    "no [delivery] notification_url: pins and kill switches notify nobody"
                );
            }
            builder = builder.with_delivery(delivery);
        }
        None => tracing::warn!("[delivery] enabled = false: webhooks are not sent"),
    }
    // The audit log goes to the integrations that ask for it, under the same rules.
    let forwarder = cfg
        .delivery
        .audit_destinations(env.clone())
        .map_err(|e| e.to_string())?
        .map(|out| {
            std::sync::Arc::new(rsh_api::backend::audit_forward::StoreAuditForwarder::new(
                backend.audit_log().clone(),
                out,
                env.clone(),
            ))
        });
    if let Some(f) = &forwarder {
        builder = builder
            .with_port::<dyn rsh_api::modules::admin::integrations::AuditForwarder>(f.clone());
    }
    // `syncCase` and the poller talk to the organisation's case tool.
    if let Some(tool) = cfg.case_tool.build().map_err(|e| e.to_string())? {
        builder =
            builder.with_port::<dyn rsh_api::modules::cases::ports::CaseToolSync>(Arc::new(tool));
    }
    // Shared artifacts go to the configured TAXII and MISP partners.
    let cti = cfg
        .cti
        .build(&cfg.sharing)
        .map_err(|e| e.to_string())?
        .map(Arc::new);
    if let Some(c) = &cti {
        builder = builder.with_port::<dyn rsh_api::modules::artifacts::model::CtiSink>(c.clone());
    }
    // Exposure correlation reads the operator's export of the organisation's assets.
    let inventory = cfg
        .inventory
        .build(env.clone())
        .map_err(|e| e.to_string())?
        .map(Arc::new);
    if let Some(i) = &inventory {
        builder = builder
            .with_port::<dyn rsh_api::modules::exploits::exposure::ExposureCorrelator>(i.clone());
    }
    if let Some(path) = &cfg.credentials.keys_file {
        let opener = rsh_api::modules::credentials::seals::CredintelOpener::from_key_file(path)?;
        builder = builder
            .with_port::<dyn rsh_api::modules::credentials::seals::SealedSecretOpener>(Arc::new(
                opener,
            ));
        tracing::info!("credential reveals open the pipeline's seals");
    }
    match &cfg.world.catalog_file {
        Some(path) => {
            let catalog = rsh_api::modules::world::engine::WorldEngine::catalog_from_file(path)?;
            let policy = cfg.world.policy.clone().unwrap_or_default();
            builder = backend.install_world_engine(builder, catalog, policy)?;
            tracing::info!("world content generated and checked by rsh-world in this process");
        }
        None => {
            if let Some(policy) = cfg.world.policy.clone() {
                builder = builder
                    .with_port::<rsh_api::modules::world::ports::WorldPolicy>(Arc::new(policy));
            }
            tracing::warn!(
                "no [world] catalog_file: content jobs stay queued for an outside builder"
            );
        }
    }
    if let Some(repository) = cfg.detection.repository().map_err(|e| e.to_string())? {
        builder = builder.with_port::<dyn rsh_api::modules::detection::jobs::RuleRepository>(
            std::sync::Arc::new(repository),
        );
    }
    // What cases refer to is kept whether or not retention is applied.
    let retention = backend.retention(
        cfg.stores
            .as_ref()
            .map(|s| s.retention.clone())
            .unwrap_or_default(),
        Duration::from_secs(cfg.retention.interval_secs),
        cfg.retention.rebuild_days,
    );
    builder = builder
        .with_port::<dyn rsh_api::modules::admin::settings::RetentionGuard>(retention.clone());
    if cfg.retention.apply {
        tracing::info!(
            every_secs = cfg.retention.interval_secs,
            "retention is applied: a pass under new or shorter periods only counts, later ones \
             delete what is past its period and no case refers to"
        );
        builder = builder.with_port::<dyn rsh_api::modules::admin::settings::RetentionApplier>(
            retention.clone(),
        );
    } else {
        tracing::warn!(
            "[retention] apply = false: nothing is deleted by age (delete rules left on the \
             stores are removed at start), retention settings cannot be changed here; legal \
             holds are recorded and enforced"
        );
    }
    let scheduler = std::sync::Arc::new(rsh_api::modules::reports::schedule::ReportScheduler);
    builder = builder.with_port::<dyn rsh_api::modules::reports::ScheduleRunner>(scheduler.clone());
    let mut builder = builder
        .with_port::<rsh_api::modules::artifacts::model::ShareSettings>(Arc::new(
            cfg.sharing.clone(),
        ))
        .with_port::<rsh_api::modules::credentials::validity::ValiditySettings>(Arc::new(
            cfg.validity.settings(),
        ))
        .with_port::<rsh_api::modules::sessions::evidence::RecorderTrust>(Arc::new(
            cfg.evidence.trust().map_err(|e| e.to_string())?,
        ));
    if let Some(taxii) = cfg
        .taxii
        .mount(config.max_body_bytes)
        .map_err(|e| e.to_string())?
    {
        tracing::info!("TAXII 2.1 mounted under /taxii2/");
        builder =
            builder.with_port::<rsh_api::modules::sharing::taxii::TaxiiMount>(Arc::new(taxii));
    }
    match oidc_verifier(&cfg, env.clone())? {
        Some(oidc) => {
            if let Err(e) = oidc.refresh().await {
                tracing::warn!(error = %e, "identity provider unreachable at start; readiness reports it until it answers");
            }
            builder = builder.with_oidc(oidc);
        }
        None => tracing::warn!(
            "no identity provider configured: people cannot sign in, only API keys and node \
             tokens authenticate"
        ),
    }
    let app = builder.with_stand_ins(stand_ins).build().map_err(|e| e.0)?;
    log_inventory(&app);
    // What the partners' connector may not let out is what the sharing module knows.
    if let Some(c) = &cti
        && let Some(opsec) = app.port::<dyn rsh_api::modules::sharing::opsec::OpsecInventory>()
        && let Some(allow) = app
            .port::<dyn rsh_api::store::Repository<rsh_api::modules::sharing::model::AllowEntry>>()
    {
        c.protect(opsec, allow);
    }
    if let Some(key) = cfg.dev.dev_key() {
        let id = rsh_api::dev::mint_dev_key(&app, cfg.dev.is_development(), &key)
            .await
            .map_err(|e| e.to_string())?;
        // The identifier and the file, never the token.
        tracing::warn!(key = %id, file = %key.path.display(), "development API key written (owner-only)");
    }
    // The live feed follows the events store (stopped when the server returns).
    let tail = app
        .port::<dyn rsh_api::modules::sessions::model::SessionStore>()
        .map(|sessions| {
            Arc::new(rsh_api::backend::live::LiveTail::new(
                app.state().clone(),
                backend.events().clone(),
                sessions,
                rsh_api::backend::live::TailLimits::default(),
            ))
        })
        .map(|t| tokio::spawn(t.run(Duration::from_secs(1), std::future::pending())));
    // The outbound queue and the watcher that feeds it (stopped when the server returns).
    let delivering = app.port::<rsh_api::outbound::Outbound>().map(|o| {
        tokio::spawn(o.run(
            app.state().clone(),
            cfg.delivery.poll(),
            std::future::pending(),
        ))
    });
    let forwarding = forwarder.map(|f| {
        tokio::spawn(f.run(
            app.state().clone(),
            cfg.delivery.poll(),
            std::future::pending(),
        ))
    });
    // The asset inventory: imported now and every interval, by each process for itself.
    let importing = inventory.map(|i| {
        let refresher = Arc::new(rsh_api::backend::estate::InventoryRefresher::new(
            i,
            backend.actor_state(),
            env.clone(),
        ));
        tokio::spawn(refresher.run(
            app.state().clone(),
            cfg.inventory.interval(),
            std::future::pending(),
        ))
    });
    // Linked cases are looked at again (stopped when the server returns).
    let polling = cfg.case_tool.poll().map(|every| {
        tokio::spawn(rsh_api::modules::cases::sync::run(
            app.state().clone(),
            every,
            std::future::pending(),
        ))
    });
    // The signal to stop, for what has to be told rather than dropped.
    let stopping = CancellationToken::new();
    tokio::spawn({
        let stopping = stopping.clone();
        async move {
            shutdown_signal().await;
            stopping.cancel();
        }
    });
    // Expiry passes (one process at a time runs them), or, without retention, the start-up
    // that takes every delete rule off the stores. A pass is told to stop and waited for: it
    // stops its delete, records and audits what went.
    let retaining = if cfg.retention.apply {
        tokio::spawn(retention.run(app.state().clone(), stopping.clone().cancelled_owned()))
    } else {
        tokio::spawn(retention.keep_everything())
    };
    // Report schedules; several processes may run them (stopped when the server returns).
    let reporting = tokio::spawn(scheduler.run(
        app.state().clone(),
        Duration::from_secs(30),
        std::future::pending(),
    ));
    // Lab jobs no worker takes: expired, or put back when a lease lapsed.
    let sweeping = tokio::spawn(rsh_api::modules::profiles::lab::run_sweep(
        app.state().clone(),
        Duration::from_secs(30),
        std::future::pending(),
    ));
    // Queued back-tests, over the events store.
    let backtesting = tokio::spawn(
        rsh_api::modules::detection::backtest::BacktestScheduler::default().run(
            app.state().clone(),
            Duration::from_secs(5),
            std::future::pending(),
        ),
    );
    let listener = tokio::net::TcpListener::bind(cfg.api.listen)
        .await
        .map_err(|e| format!("bind {}: {e}", cfg.api.listen))?;
    let local = listener.local_addr().map_err(|e| e.to_string())?;
    tracing::info!(listen = %local, "rsh-api listening");
    let told = stopping.clone().cancelled_owned();
    let served = rsh_api::server::serve(listener, app.router(), &config, told)
        .await
        .map_err(|e| e.to_string());
    stopping.cancel();
    if let Some(t) = tail {
        t.abort();
    }
    if let Some(t) = delivering {
        t.abort();
    }
    reporting.abort();
    backtesting.abort();
    if let Some(t) = forwarding {
        t.abort();
    }
    if let Some(t) = importing {
        t.abort();
    }
    if let Some(t) = polling {
        t.abort();
    }
    sweeping.abort();
    // Last, with the state store still open: the pass has its own limit, this is the backstop.
    if cfg.retention.apply {
        if tokio::time::timeout(RETENTION_STOP, retaining)
            .await
            .is_err()
        {
            tracing::error!("a retention pass did not stop in time");
        }
    } else {
        retaining.abort();
    }
    served
}
