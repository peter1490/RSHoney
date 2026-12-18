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
use rsh_base::{Env, SystemEnv};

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
    match cfg.signing.signer().map_err(|e| e.to_string())? {
        Some(signer) => {
            use rsh_api::modules::fleet::model::Signer as _;
            tracing::info!(key_id = %signer.key_id(), "desired-state signing key loaded from its file");
            builder = builder.with_port::<dyn rsh_api::modules::fleet::model::Signer>(
                std::sync::Arc::new(signer),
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
        tracing::info!("TAXII 2.1 mounted under /taxii2/ (in-memory store)");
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
    let app = builder.build().map_err(|e| e.0)?;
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
    let listener = tokio::net::TcpListener::bind(cfg.api.listen)
        .await
        .map_err(|e| format!("bind {}: {e}", cfg.api.listen))?;
    let local = listener.local_addr().map_err(|e| e.to_string())?;
    tracing::info!(listen = %local, "rsh-api listening");
    let served = rsh_api::server::serve(listener, app.router(), &config, shutdown_signal())
        .await
        .map_err(|e| e.to_string());
    if let Some(t) = tail {
        t.abort();
    }
    served
}
