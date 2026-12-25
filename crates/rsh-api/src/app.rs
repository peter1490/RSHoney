//! Application assembly: ports, module registration, the per-operation middleware
//! (authenticate → rate-limit → authorise → 501 for contract-only operations → handler →
//! audit check), the request context handlers receive, and the validating extractors.

use std::any::{Any, TypeId};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::extract::{ConnectInfo, FromRequest, FromRequestParts, Request, State};
use axum::handler::Handler;
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodFilter, MethodRouter, on};
use http::request::Parts;
use http::{HeaderValue, StatusCode, header};
use http_body_util::{BodyExt, LengthLimitError, Limited};
use rsh_base::Env;
use rsh_core::Timestamp;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::sync::Semaphore;

use crate::audit::{
    AuditActor, AuditEntry, AuditEvent, AuditLog, AuditOutcome, AuditRecord, AuditUnit,
    MemoryAuditLog,
};
use crate::auth::apikey::{ApiKeyRecord, ApiKeys};
use crate::auth::node::{NodeCredentialRecord, NodeCredentials};
use crate::auth::oidc::OidcVerifier;
use crate::auth::{Authenticator, Principal, PrincipalKind, unauthenticated};
use crate::authz::approvals::{ApprovalExecutor, ApprovalKind, ApprovalRequest, Approvals};
use crate::authz::grants::{Grant, RepoGrantStore};
use crate::authz::{Access, Authorizer, Decision, Permission};
use crate::config::ApiConfig;
use crate::contract::openapi::{WebhookSpec, document};
use crate::contract::{AuditPolicy, ModuleInfo, Op, OperationSpec};
use crate::error::{ApiError, ErrorCode, FieldProblem, Location, clip, current_request_id};
use crate::http::{AccessInfo, RateLimiter, rate_limited};
use crate::ids::AuditRecordId;
use crate::inventory::{Capability, PortClass, PortEntry, PortSource, StandInPolicy, classify};
use crate::list::export::{ListSource, respond};
use crate::list::{ExportFormat, ListRequest};
use crate::modules::honeytokens::limit::{IntakeLimiter, IntakeRefused};
use crate::store::{MemoryRepository, Repository};

/// Ports and services by type (`Arc<dyn Trait>` or `Arc<Concrete>`).
#[derive(Default)]
pub struct PortMap(HashMap<TypeId, Slot>);

struct Slot {
    value: Box<dyn Any + Send + Sync>,
    name: &'static str,
    source: PortSource,
    /// Set for a stand-in the policy does not let answer.
    unconfigured: Option<Capability>,
}

impl PortMap {
    /// Inserts (or replaces) the port `P` with an adapter.
    pub fn insert<P: ?Sized + Send + Sync + 'static>(&mut self, port: Arc<P>) {
        self.insert_from(port, PortSource::Injected);
    }

    fn insert_from<P: ?Sized + Send + Sync + 'static>(&mut self, port: Arc<P>, source: PortSource) {
        self.0.insert(
            TypeId::of::<P>(),
            Slot {
                value: Box::new(port),
                name: std::any::type_name::<P>(),
                source,
                unconfigured: None,
            },
        );
    }

    /// The port `P`; `None` also for a stand-in that may not answer.
    pub fn get<P: ?Sized + Send + Sync + 'static>(&self) -> Option<Arc<P>> {
        self.0
            .get(&TypeId::of::<P>())
            .filter(|s| s.unconfigured.is_none())
            .and_then(|s| s.value.downcast_ref::<Arc<P>>())
            .cloned()
    }

    /// The capability `P` stands for, when nothing real is behind it.
    fn unconfigured<P: ?Sized + 'static>(&self) -> Option<Capability> {
        self.0.get(&TypeId::of::<P>()).and_then(|s| s.unconfigured)
    }

    /// Every port, by name.
    fn inventory(&self) -> Vec<PortEntry> {
        let mut out: Vec<PortEntry> = self
            .0
            .iter()
            .map(|(id, s)| PortEntry {
                port: s.name,
                source: s.source,
                class: match s.source {
                    PortSource::Default => classify(*id),
                    _ => None,
                },
                unconfigured: s.unconfigured,
            })
            .collect();
        out.sort_by_key(|e| e.port);
        out
    }

    /// Applies `policy` to the stand-ins.
    fn apply(&mut self, policy: StandInPolicy) -> Result<(), String> {
        if policy == StandInPolicy::Keep {
            return Ok(());
        }
        let production = policy == StandInPolicy::Production;
        let (mut unknown, mut missing) = (Vec::new(), Vec::new());
        for (id, slot) in &mut self.0 {
            match slot.source {
                PortSource::Injected | PortSource::Repository => {}
                PortSource::MemoryRepository => {
                    if production {
                        missing.push(slot.name);
                    }
                }
                PortSource::Default => match classify(*id) {
                    None => unknown.push(slot.name),
                    Some(PortClass::Capability(c)) => slot.unconfigured = Some(c),
                    Some(PortClass::Required) => {
                        if production {
                            missing.push(slot.name);
                        }
                    }
                    Some(PortClass::Builtin | PortClass::Reviewed(_)) => {}
                },
            }
        }
        unknown.sort_unstable();
        missing.sort_unstable();
        if !unknown.is_empty() {
            return Err(format!(
                "in-memory ports that are not classified in `inventory::classify`: {}",
                unknown.join(", ")
            ));
        }
        if !missing.is_empty() {
            return Err(format!(
                "outside development these ports need an adapter and have only an in-memory \
                 stand-in: {}",
                missing.join(", ")
            ));
        }
        Ok(())
    }
}

/// Shared state of the application.
#[derive(Clone)]
pub struct AppState(Arc<Inner>);

struct Inner {
    env: Arc<dyn Env>,
    config: Arc<ApiConfig>,
    authn: Authenticator,
    authz: Authorizer,
    audit: Arc<dyn AuditLog>,
    approvals: Arc<Approvals>,
    ports: PortMap,
    /// The repository collections the modules registered.
    collections: Vec<&'static str>,
    ops: Vec<Arc<OperationSpec>>,
    modules: Vec<ModuleInfo>,
    webhooks: Vec<WebhookSpec>,
    contract: OnceLock<Value>,
    principal_limiter: RateLimiter,
    address_limiter: RateLimiter,
    intake_limiter: IntakeLimiter,
    inflight: Arc<Semaphore>,
    metrics: Arc<crate::metrics::ApiMetrics>,
    refusals: Refusals,
}

/// How long the refusals of one caller are counted rather than recorded.
const REFUSAL_RECORD_EVERY: Duration = Duration::from_secs(60);

/// What was last recorded of each caller an operation counts the refusals of.
#[derive(Default)]
struct Refusals(Mutex<BTreeMap<String, Refused>>);

struct Refused {
    recorded_at: Timestamp,
    unrecorded: u64,
}

impl Refused {
    fn counting(&self, now: Timestamp) -> bool {
        now.duration_since(self.recorded_at)
            .is_some_and(|d| d < REFUSAL_RECORD_EVERY)
    }

    fn record(&mut self, now: Timestamp) -> u64 {
        self.recorded_at = now;
        std::mem::take(&mut self.unrecorded)
    }
}

impl Refusals {
    fn callers(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Refused>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether this refusal gets a record, and if so how many before it did not. At most
    /// `bound` callers are remembered; one more is recorded every time.
    fn take(&self, caller: &str, now: Timestamp, bound: usize) -> Option<u64> {
        let mut callers = self.callers();
        if let Some(r) = callers.get_mut(caller) {
            if r.counting(now) {
                r.unrecorded = r.unrecorded.saturating_add(1);
                return None;
            }
            return Some(r.record(now));
        }
        if callers.len() >= bound {
            callers.retain(|_, r| r.unrecorded > 0 || r.counting(now));
        }
        if callers.len() < bound {
            let r = Refused {
                recorded_at: now,
                unrecorded: 0,
            };
            callers.insert(caller.to_owned(), r);
        }
        Some(0)
    }

    /// The refusals of `caller` counted and not recorded, once their time is over.
    fn overdue(&self, caller: &str, now: Timestamp) -> Option<u64> {
        let mut callers = self.callers();
        let r = callers.get_mut(caller)?;
        (r.unrecorded > 0 && !r.counting(now)).then(|| r.record(now))
    }
}

impl AppState {
    /// Clock and randomness.
    pub fn env(&self) -> &Arc<dyn Env> {
        &self.0.env
    }
    /// Configuration.
    pub fn config(&self) -> &ApiConfig {
        &self.0.config
    }
    /// Authentication.
    pub fn authn(&self) -> &Authenticator {
        &self.0.authn
    }
    /// Authorisation.
    pub fn authz(&self) -> &Authorizer {
        &self.0.authz
    }
    /// Audit log.
    pub fn audit_log(&self) -> &Arc<dyn AuditLog> {
        &self.0.audit
    }
    /// Approvals.
    pub fn approvals(&self) -> &Arc<Approvals> {
        &self.0.approvals
    }
    /// A port; `None` also for one that answers `not_configured`.
    pub fn port<P: ?Sized + Send + Sync + 'static>(&self) -> Option<Arc<P>> {
        self.0.ports.get::<P>()
    }
    /// The collections the modules registered a repository for. One whose repository was
    /// injected before its module asked for it is not listed.
    pub fn collections(&self) -> &[&'static str] {
        &self.0.collections
    }
    /// Every port: where it came from, and what answers `not_configured` because of it.
    pub fn inventory(&self) -> Vec<PortEntry> {
        self.0.ports.inventory()
    }
    /// Every operation.
    pub fn operations(&self) -> &[Arc<OperationSpec>] {
        &self.0.ops
    }
    /// Every module.
    pub fn modules(&self) -> &[ModuleInfo] {
        &self.0.modules
    }
    /// The OpenAPI document (built once).
    pub fn contract(&self) -> &Value {
        self.0
            .contract
            .get_or_init(|| document(&self.0.ops, &self.0.modules, &self.0.webhooks))
    }
    /// Now, from the environment.
    pub fn now(&self) -> Timestamp {
        Timestamp::now(self.0.env.as_ref())
    }
    /// Process counters (`/metrics`).
    pub fn metrics(&self) -> &Arc<crate::metrics::ApiMetrics> {
        &self.0.metrics
    }
}

/// What modules register with.
pub struct Registrar {
    env: Arc<dyn Env>,
    config: Arc<ApiConfig>,
    ports: PortMap,
    module: Option<ModuleInfo>,
    routes: Vec<(Arc<OperationSpec>, MethodRouter<AppState>)>,
    modules: Vec<ModuleInfo>,
    webhooks: Vec<WebhookSpec>,
    executors: HashMap<ApprovalKind, Arc<dyn ApprovalExecutor>>,
    errors: Vec<String>,
    repos: RepoBackend,
    collections: HashMap<&'static str, TypeId>,
}

/// Where the repositories the modules register live.
#[derive(Clone, Default)]
pub enum RepoBackend {
    /// In process ([`MemoryRepository`]): tests and development.
    #[default]
    Memory,
    /// The state store, in the generic form ([`crate::backend::docs::DocRepository`]).
    State(Arc<crate::backend::StateShared>),
}

fn filter_of(m: &http::Method) -> Option<MethodFilter> {
    MethodFilter::try_from(m.clone()).ok()
}

impl Registrar {
    /// Starts registering `info`'s operations (called by the module registry).
    pub fn begin(&mut self, info: ModuleInfo) {
        self.module = Some(info);
        self.modules.push(info);
    }
    /// Clock and randomness.
    pub fn env(&self) -> Arc<dyn Env> {
        self.env.clone()
    }
    /// Configuration.
    pub fn config(&self) -> Arc<ApiConfig> {
        self.config.clone()
    }
    /// A port injected or registered so far, without a default.
    pub fn existing<P: ?Sized + Send + Sync + 'static>(&self) -> Option<Arc<P>> {
        self.ports.get::<P>()
    }

    /// The injected port `P`, or `default()` (an in-memory implementation) if none was
    /// injected. Either way the port is shared with other modules and tests.
    pub fn port<P: ?Sized + Send + Sync + 'static>(
        &mut self,
        default: impl FnOnce() -> Arc<P>,
    ) -> Arc<P> {
        if let Some(p) = self.ports.get::<P>() {
            return p;
        }
        let p = default();
        self.ports.insert_from(p.clone(), PortSource::Default);
        p
    }
    /// The repository of `V` named `collection`: the injected one, else one on the configured
    /// backend (state store or memory) holding at most `capacity` records.
    pub fn repository<V>(
        &mut self,
        collection: &'static str,
        capacity: usize,
    ) -> Arc<dyn Repository<V>>
    where
        V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
    {
        self.repository_with::<V>(collection, capacity, None)
    }

    /// [`Registrar::repository`] with a typed projection kept in step on the state store.
    pub fn repository_with<V>(
        &mut self,
        collection: &'static str,
        capacity: usize,
        projection: Option<Arc<dyn crate::backend::docs::Projection<V>>>,
    ) -> Arc<dyn Repository<V>>
    where
        V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
    {
        if let Some(p) = self.ports.get::<dyn Repository<V>>() {
            return p;
        }
        let ty = TypeId::of::<V>();
        if let Some(prev) = self.collections.insert(collection, ty)
            && prev != ty
        {
            self.errors.push(format!(
                "collection `{collection}` is used by two record types"
            ));
        }
        let mut source = PortSource::Repository;
        let repo: Arc<dyn Repository<V>> = match &self.repos {
            RepoBackend::Memory => {
                source = PortSource::MemoryRepository;
                Arc::new(MemoryRepository::<V>::new(capacity))
            }
            RepoBackend::State(shared) => {
                let mut d = crate::backend::docs::DocRepository::<V>::new(
                    shared.clone(),
                    collection,
                    capacity,
                );
                if let Some(p) = projection {
                    d = d.with_projection(p);
                }
                Arc::new(d)
            }
        };
        self.ports.insert_from(repo.clone(), source);
        repo
    }

    /// The repository of the resource `R` (collection `R::KIND`).
    pub fn resource_repository<R: crate::modules::shared::Resource>(
        &mut self,
        capacity: usize,
    ) -> Arc<dyn Repository<crate::modules::shared::Stored<R>>> {
        self.repository::<crate::modules::shared::Stored<R>>(R::KIND, capacity)
    }

    /// Publishes a service for handlers (`ctx.port::<P>()`).
    pub fn provide<P: ?Sized + Send + Sync + 'static>(&mut self, value: Arc<P>) {
        self.ports.insert_from(value, PortSource::Default);
    }
    fn push(&mut self, op: Op, router: MethodRouter<AppState>) {
        let module = self.module.map(|m| m.name).unwrap_or("system");
        let spec = op.finish(module);
        if spec.summary.is_empty() {
            self.errors.push(format!("{} has no summary", spec.id));
        }
        self.routes.push((Arc::new(spec), router));
    }
    /// Registers an implemented operation.
    pub fn add<H, T>(&mut self, op: Op, handler: H)
    where
        H: Handler<T, AppState>,
        T: 'static,
    {
        match filter_of(&op.0.method) {
            Some(f) => self.push(op, on(f, handler)),
            None => self.errors.push(format!("{}: unsupported method", op.0.id)),
        }
    }
    /// Registers a contract-only operation (answers 501).
    pub fn stub(&mut self, op: Op) {
        let op = op.not_implemented();
        match filter_of(&op.0.method) {
            Some(f) => self.push(op, on(f, not_implemented)),
            None => self.errors.push(format!("{}: unsupported method", op.0.id)),
        }
    }
    /// Declares one more code an already registered operation answers (for operations built by
    /// a generic helper, such as [`crate::modules::shared::crud`]).
    pub fn also_answers(&mut self, id: &str, code: ErrorCode) {
        match self.routes.iter_mut().find(|(spec, _)| spec.id == id) {
            Some((spec, _)) => {
                Arc::make_mut(spec).errors.insert(code);
            }
            None => self
                .errors
                .push(format!("no operation `{id}` to declare `{code}` on")),
        }
    }
    /// Declares a webhook event.
    pub fn webhook(&mut self, w: WebhookSpec) {
        self.webhooks.push(w);
    }
    /// Registers the executor of an approval kind.
    pub fn approval_executor(&mut self, kind: ApprovalKind, exec: Arc<dyn ApprovalExecutor>) {
        self.executors.insert(kind, exec);
    }
}

async fn not_implemented() -> Response {
    ApiError::new(ErrorCode::NotImplemented).into_response()
}

/// Builds an [`App`].
pub struct ApiBuilder {
    env: Arc<dyn Env>,
    config: ApiConfig,
    ports: PortMap,
    oidc: Option<Arc<OidcVerifier>>,
    extra: Vec<(ModuleInfo, ExtraModule)>,
    repos: RepoBackend,
    stand_ins: StandInPolicy,
    delivery: Option<crate::outbound::DeliveryConfig>,
}

/// Registration function of a module added with [`ApiBuilder::with_module`].
pub type ExtraModule = Box<dyn FnOnce(&mut Registrar) + Send>;

/// Why the application could not be assembled (a programming error caught at start-up).
#[derive(Clone, Debug, thiserror::Error)]
#[error("invalid API assembly: {0}")]
pub struct BuildError(pub String);

/// The assembled application.
pub struct App {
    state: AppState,
    router: Router,
}

impl ApiBuilder {
    /// A builder over `env` (clock, randomness) and `config`.
    pub fn new(env: Arc<dyn Env>, config: ApiConfig) -> Self {
        Self {
            env,
            config,
            ports: PortMap::default(),
            oidc: None,
            extra: Vec::new(),
            repos: RepoBackend::Memory,
            stand_ins: StandInPolicy::Keep,
            delivery: None,
        }
    }

    /// Sends webhooks and notifications through the outbound queue ([`crate::outbound`]).
    pub fn with_delivery(mut self, delivery: crate::outbound::DeliveryConfig) -> Self {
        self.delivery = Some(delivery);
        self
    }

    /// What to do with ports that are still in-memory stand-ins once everything is registered
    /// (default: keep them, for tests; the binary is strict, see [`crate::inventory`]).
    pub fn with_stand_ins(mut self, policy: StandInPolicy) -> Self {
        self.stand_ins = policy;
        self
    }

    /// Keeps every repository the modules register on this backend (default: memory).
    pub fn with_repositories(mut self, repos: RepoBackend) -> Self {
        self.repos = repos;
        self
    }

    /// Registers one more module after the built-in registry (integration crates adding
    /// deployment-specific operations; tests). Its operations go through the same middleware
    /// and appear in the contract.
    pub fn with_module(
        mut self,
        info: ModuleInfo,
        register: impl FnOnce(&mut Registrar) + Send + 'static,
    ) -> Self {
        self.extra.push((info, Box::new(register)));
        self
    }

    /// Injects a port (storage adapter, signer, notifier…) in place of the in-memory default.
    pub fn with_port<P: ?Sized + Send + Sync + 'static>(mut self, port: Arc<P>) -> Self {
        self.ports.insert(port);
        self
    }

    /// Validates access tokens of this identity provider.
    pub fn with_oidc(mut self, oidc: Arc<OidcVerifier>) -> Self {
        self.oidc = Some(oidc);
        self
    }

    /// Registers every module and assembles the router.
    pub fn build(self) -> Result<App, BuildError> {
        let config = Arc::new(self.config);
        let mut r = Registrar {
            env: self.env.clone(),
            config: config.clone(),
            ports: self.ports,
            module: None,
            routes: Vec::new(),
            modules: Vec::new(),
            webhooks: Vec::new(),
            executors: HashMap::new(),
            errors: Vec::new(),
            repos: self.repos,
            collections: HashMap::new(),
        };
        let audit: Arc<dyn AuditLog> =
            r.port(|| Arc::new(MemoryAuditLog::default()) as Arc<dyn AuditLog>);
        use crate::backend::projections as proj;
        let keys = r.repository_with::<ApiKeyRecord>(
            "api_key",
            10_000,
            Some(Arc::new(proj::ApiKeyProjection)),
        );
        let nodes = r.repository::<NodeCredentialRecord>("node_credential", 10_000);
        let grants =
            r.repository_with::<Grant>("grant", 10_000, Some(Arc::new(proj::GrantProjection)));
        let approvals_repo = r.repository_with::<ApprovalRequest>(
            "approval",
            10_000,
            Some(Arc::new(proj::ApprovalProjection)),
        );
        crate::backend::projected::register(&mut r);
        crate::modules::register_all(&mut r);
        for (info, register) in self.extra {
            r.begin(info);
            register(&mut r);
        }
        if !r.errors.is_empty() {
            return Err(BuildError(r.errors.join("; ")));
        }
        if let Some(delivery) = self.delivery {
            crate::outbound::install(&mut r.ports, delivery, self.env.clone())
                .map_err(BuildError)?;
        }
        r.ports.apply(self.stand_ins).map_err(BuildError)?;
        let mut seen_ids = BTreeSet::new();
        let mut seen_routes = BTreeSet::new();
        for (op, _) in &r.routes {
            if !seen_ids.insert(op.id) {
                return Err(BuildError(format!("duplicate operation id {}", op.id)));
            }
            if !seen_routes.insert((op.method.to_string(), op.path)) {
                return Err(BuildError(format!(
                    "duplicate route {} {}",
                    op.method, op.path
                )));
            }
        }
        let touch = config.credential_touch_interval;
        let authn = Authenticator::new(
            self.oidc,
            ApiKeys::new(keys, touch),
            NodeCredentials::new(nodes, touch),
        );
        let authz = Authorizer::new(Arc::new(RepoGrantStore::new(grants)));
        let approvals = Arc::new(Approvals::new(
            approvals_repo,
            std::mem::take(&mut r.executors),
        ));
        let routes = std::mem::take(&mut r.routes);
        let state = AppState(Arc::new(Inner {
            env: self.env,
            principal_limiter: RateLimiter::new(
                config.principal_rate,
                config.principal_burst,
                config.rate_max_keys,
            ),
            address_limiter: RateLimiter::new(
                config.anonymous_rate,
                config.anonymous_burst,
                config.rate_max_keys,
            ),
            intake_limiter: IntakeLimiter::new(
                config.intake_rate,
                config.intake_burst,
                config.rate_max_keys,
            ),
            inflight: Arc::new(Semaphore::new(config.max_concurrent_requests.max(1))),
            metrics: Arc::new(crate::metrics::ApiMetrics::default()),
            refusals: Refusals::default(),
            config: config.clone(),
            authn,
            authz,
            audit,
            approvals,
            collections: r.collections.keys().copied().collect(),
            ports: r.ports,
            ops: routes.iter().map(|(s, _)| s.clone()).collect(),
            modules: r.modules,
            webhooks: r.webhooks,
            contract: OnceLock::new(),
        }));
        // Two different types under one schema name would make the contract lie: refused.
        let clashes = crate::contract::openapi::schema_name_clashes(state.contract());
        if !clashes.is_empty() {
            return Err(BuildError(format!(
                "schema names used by more than one type: {}",
                clashes.join(", ")
            )));
        }
        let mut router: Router<AppState> = Router::new();
        for (spec, mr) in routes {
            let layered = mr.layer(from_fn_with_state((state.clone(), spec.clone()), operation));
            router = router.route(spec.path, layered);
        }
        let mut router = router
            .fallback(fallback_not_found)
            .method_not_allowed_fallback(fallback_method)
            .with_state(state.clone());
        if !config.cors_origins.is_empty() {
            let origins: Vec<HeaderValue> = config
                .cors_origins
                .iter()
                .filter_map(|o| HeaderValue::from_str(o).ok())
                .collect();
            let cors = tower_http::cors::CorsLayer::new()
                .allow_origin(origins)
                .allow_methods([
                    http::Method::GET,
                    http::Method::POST,
                    http::Method::PUT,
                    http::Method::PATCH,
                    http::Method::DELETE,
                ])
                .allow_headers([
                    header::AUTHORIZATION,
                    header::CONTENT_TYPE,
                    header::IF_MATCH,
                    header::IF_NONE_MATCH,
                    crate::http::REQUEST_ID_HEADER,
                ])
                .expose_headers([
                    header::ETAG,
                    crate::http::REQUEST_ID_HEADER,
                    header::RETRY_AFTER,
                ])
                .max_age(std::time::Duration::from_secs(600));
            router = router.layer(cors);
        }
        let router = router
            .layer(tower_http::catch_panic::CatchPanicLayer::custom(on_panic))
            .layer(from_fn_with_state(state.clone(), crate::http::edge));
        Ok(App { state, router })
    }
}

fn on_panic(_: Box<dyn Any + Send + 'static>) -> Response {
    tracing::error!("handler panicked");
    ApiError::internal().into_response()
}

async fn fallback_not_found() -> Response {
    ApiError::not_found("route").into_response()
}

async fn fallback_method() -> Response {
    ApiError::new(ErrorCode::MethodNotAllowed).into_response()
}

impl App {
    /// The router (serve it with [`crate::server::serve`], or call it in tests).
    pub fn router(&self) -> Router {
        self.router.clone()
    }
    /// Shared state.
    pub fn state(&self) -> &AppState {
        &self.state
    }
    /// A port (tests reach the in-memory implementations this way).
    pub fn port<P: ?Sized + Send + Sync + 'static>(&self) -> Option<Arc<P>> {
        self.state.port::<P>()
    }
}

/// Per-request context the operation middleware hands to the handler.
pub struct RequestCtx {
    /// Request identifier.
    pub request_id: String,
    /// Caller.
    pub principal: Principal,
    /// Authorisation decision.
    pub decision: Decision,
    /// Operation.
    pub op: Arc<OperationSpec>,
    /// Client address.
    pub source: Option<IpAddr>,
    audited: AtomicBool,
    /// The decision audit records name instead of the route's, on a route that lets any of
    /// several permissions in and then checks one of them ([`Ctx::record_under`]).
    checked: OnceLock<Decision>,
}

/// What handlers receive: state plus the request context.
#[derive(Clone)]
pub struct Ctx {
    /// State.
    pub state: AppState,
    /// Request context.
    pub req: Arc<RequestCtx>,
}

impl Ctx {
    /// The context of work the platform does on a person's standing order, outside any
    /// request: it acts as `system:<component>` and is audited under `operation`, the one it
    /// carries out. `None` when no such operation is registered.
    pub(crate) fn system(
        state: &AppState,
        component: &str,
        operation: &str,
        permission: Permission,
        request_id: String,
    ) -> Option<Ctx> {
        let op = state
            .operations()
            .iter()
            .find(|o| o.id == operation)?
            .clone();
        Some(Ctx {
            state: state.clone(),
            req: Arc::new(RequestCtx {
                request_id,
                principal: Principal {
                    id: format!("system:{component}"),
                    kind: PrincipalKind::System,
                    display_name: None,
                    email: None,
                    roles: Default::default(),
                    expires_at: None,
                    node: None,
                    api_key: None,
                    owner: None,
                },
                decision: Decision::Direct(permission),
                op,
                source: None,
                audited: AtomicBool::new(false),
                checked: OnceLock::new(),
            }),
        })
    }
}

impl FromRequestParts<AppState> for Ctx {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let req = parts
            .extensions
            .get::<Arc<RequestCtx>>()
            .cloned()
            .ok_or_else(ApiError::internal)?;
        Ok(Ctx {
            state: state.clone(),
            req,
        })
    }
}

impl Ctx {
    /// Caller.
    pub fn principal(&self) -> &Principal {
        &self.req.principal
    }
    /// Now.
    pub fn now(&self) -> Timestamp {
        self.state.now()
    }
    /// Clock and randomness.
    pub fn env(&self) -> &dyn Env {
        self.state.env().as_ref()
    }
    /// Configuration.
    pub fn config(&self) -> &ApiConfig {
        self.state.config()
    }
    /// A port or service; `not_configured` when nothing real stands behind it, 500 if it was
    /// never registered (a wiring error). Ask before writing anything the port would act on.
    pub fn port<P: ?Sized + Send + Sync + 'static>(&self) -> Result<Arc<P>, ApiError> {
        if let Some(capability) = self.state.0.ports.unconfigured::<P>() {
            return Err(ApiError::not_configured(capability));
        }
        self.state.port::<P>().ok_or_else(|| {
            tracing::error!(port = std::any::type_name::<P>(), "port not registered");
            ApiError::internal()
        })
    }
    /// Decides one more permission for this caller (operations with several access paths).
    pub async fn require(&self, p: Permission) -> Result<Decision, ApiError> {
        let d = self
            .state
            .authz()
            .decide(self.principal(), Access::Permission(p), self.now())
            .await;
        if let Err(e) = &d {
            self.audit_outcome(AuditOutcome::Denied, Some(p), e, None)
                .await;
        }
        d
    }
    /// True when the caller holds `p` directly (no grant, no second approver).
    pub fn holds(&self, p: Permission) -> bool {
        crate::authz::best_mode(&self.principal().roles, p) == Some(crate::authz::Mode::Direct)
            && matches!(
                self.principal().kind,
                PrincipalKind::User | PrincipalKind::ApiKey
            )
    }

    /// Takes `n` reports of the caller's honeytoken intake budget, all of them or none:
    /// `rate_limited` with the time until there is room for all, refused as invalid when
    /// there never will be.
    pub(crate) fn take_intake(&self, n: usize) -> Result<(), ApiError> {
        let key = self.principal().id.clone();
        self.state
            .0
            .intake_limiter
            .take(&key, n, self.env())
            .map_err(|refused| match refused {
                IntakeRefused::TooLarge { most } => {
                    ApiError::invalid_field("reports", format!("at most {most} reports at once"))
                }
                IntakeRefused::Wait(seconds) => rate_limited(seconds),
            })
    }

    /// Names `decision` in the audit records of this request, when the route's own decision
    /// only says which of several permissions the caller happened to hold first. The first
    /// call wins.
    pub(crate) fn record_under(&self, decision: &Decision) {
        if matches!(self.req.op.access, Access::AnyOf(_)) {
            let _ = self.req.checked.set(decision.clone());
        }
    }

    fn entry(&self, ev: AuditEvent, outcome: AuditOutcome) -> AuditEntry {
        let op = &self.req.op;
        let decision = self.req.checked.get().unwrap_or(&self.req.decision);
        AuditEntry {
            id: AuditRecordId::generate(self.env()),
            at: self.now(),
            request_id: self.req.request_id.clone(),
            actor: AuditActor::of(self.principal()),
            source: self.req.source.map(|s| s.to_string()),
            action: ev.action.unwrap_or_else(|| op.id.to_owned()),
            route: format!("{} {}", op.method, op.path),
            permission: decision.permission(),
            mode: decision.mode(),
            grant: decision.grant().map(|g| g.id),
            approval: ev.approval,
            object: ev.object,
            outcome,
            status: None,
            error: None,
            before: ev.before,
            after: ev.after,
            detail: ev.detail,
        }
    }

    /// Writes a success record. Call before committing the change (or returning the data);
    /// on error, return it: the action must not happen.
    pub async fn audit(&self, ev: AuditEvent) -> Result<AuditRecord, ApiError> {
        let entry = self.entry(ev, AuditOutcome::Success);
        match self.state.audit_log().append(entry).await {
            Ok(r) => {
                self.req.audited.store(true, Ordering::SeqCst);
                Ok(r)
            }
            Err(e) => {
                tracing::error!(error = %e, "audit write failed; action refused");
                Err(ApiError::new(ErrorCode::AuditUnavailable).retry_after(5))
            }
        }
    }

    /// Says that this call of an audited operation changed nothing a record is for (a node
    /// repeating its report). What does change is recorded with [`Ctx::audit_write`]. Only an
    /// operation declared [`crate::contract::Op::may_record_nothing`] may: any other answers
    /// `audit_missing` as before.
    pub(crate) fn nothing_to_audit(&self) {
        if self.req.op.may_record_nothing {
            self.req.audited.store(true, Ordering::SeqCst);
        }
    }

    /// Records a change that the very next state write commits (same transaction when the
    /// audit log is [`AuditLog::transactional`] and the write goes to a state repository;
    /// otherwise the record is written now, as [`Ctx::audit`] does). Use it only when nothing
    /// but that repository write follows: a record still staged when the handler returns is
    /// appended then, and an outside effect before it would not be covered in time.
    pub async fn audit_write(&self, ev: AuditEvent) -> Result<(), ApiError> {
        if self.state.audit_log().transactional()
            && let Some(unit) = AuditUnit::current()
        {
            unit.stage(self.entry(ev, AuditOutcome::Success));
            self.req.audited.store(true, Ordering::SeqCst);
            return Ok(());
        }
        self.audit(ev).await.map(|_| ())
    }

    /// Writes the records staged by [`Ctx::audit_write`] now (before an outside effect).
    pub async fn flush_audit(&self) -> Result<(), ApiError> {
        let Some(unit) = AuditUnit::current() else {
            return Ok(());
        };
        let staged = unit.take();
        if staged.is_empty() {
            return Ok(());
        }
        self.state
            .audit_log()
            .append_many(staged)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "audit write failed; action refused");
                ApiError::new(ErrorCode::AuditUnavailable).retry_after(5)
            })
    }

    /// Who refusals are counted for: the node, however many credentials it uses.
    fn caller(&self) -> String {
        let p = self.principal();
        p.node.as_ref().map_or_else(|| p.id.clone(), |n| n.label())
    }

    /// The record of a refused call, after `unrecorded` others that have none.
    async fn audit_refusal(
        &self,
        outcome: AuditOutcome,
        err: &ApiError,
        status: StatusCode,
        unrecorded: u64,
    ) {
        let mut entry = self.entry(AuditEvent::new(), outcome);
        entry.status = Some(status.as_u16());
        entry.error = Some(err.code.as_str().to_owned());
        if unrecorded > 0 {
            entry.detail = Some(json!({"unrecorded_refusals": unrecorded}));
        }
        if let Err(e) = self.state.audit_log().append(entry).await {
            tracing::error!(error = %e, "audit write of a refusal failed");
        }
    }

    /// Writes how often this caller was refused without a record, once the time it was
    /// counted over has passed. `ev` names the operation that counted.
    pub(crate) async fn record_counted_refusals(&self, ev: AuditEvent) {
        let now = self.now();
        let Some(n) = self.state.0.refusals.overdue(&self.caller(), now) else {
            return;
        };
        let ev = ev.detail(json!({"unrecorded_refusals": n}));
        let entry = self.entry(ev, AuditOutcome::Failed);
        if let Err(e) = self.state.audit_log().append(entry).await {
            tracing::error!(error = %e, "audit write of counted refusals failed");
        }
    }

    pub(crate) async fn audit_outcome(
        &self,
        outcome: AuditOutcome,
        permission: Option<Permission>,
        err: &ApiError,
        status: Option<StatusCode>,
    ) {
        let mut entry = self.entry(AuditEvent::new(), outcome);
        if permission.is_some() && permission != entry.permission {
            // The mode and the grant belong to the decision's own permission.
            entry.permission = permission;
            entry.mode = None;
            entry.grant = None;
        }
        entry.status = Some(status.unwrap_or_else(|| err.status()).as_u16());
        entry.error = Some(err.code.as_str().to_owned());
        if let Err(e) = self.state.audit_log().append(entry).await {
            tracing::error!(error = %e, "audit write of a refusal failed");
        }
    }

    /// Answers a list request: one JSON page, or a streamed export (audited).
    pub async fn list<T: Serialize + Send + 'static, E>(
        &self,
        req: ListRequest<E>,
        source: Arc<dyn ListSource<T>>,
    ) -> Result<Response, ApiError> {
        if req.format != ExportFormat::Json {
            self.audit(
                AuditEvent::new()
                    .action(&format!("{}.export", self.req.op.id))
                    .detail(json!({
                        "format": format!("{:?}", req.format).to_lowercase(),
                        "filtered": req.query.filter.is_some(),
                        "query": req.query.fingerprint,
                    })),
            )
            .await?;
        }
        respond(
            req.query,
            req.format,
            source,
            self.config().list.max_export_rows,
        )
        .await
    }

    /// Parses the list parameters of this operation.
    pub fn list_request<E: DeserializeOwned + Default>(
        &self,
        raw_query: Option<&str>,
    ) -> Result<ListRequest<E>, ApiError> {
        let spec = self.req.op.list.ok_or_else(ApiError::internal)?;
        let req = ListRequest::parse(raw_query, self.req.op.id, &spec, &self.config().list)?;
        if !self.req.op.export && req.format != crate::list::ExportFormat::Json {
            return Err(ApiError::invalid_param(
                crate::error::Location::Query,
                "format",
                "this operation answers JSON pages only (no export)",
            ));
        }
        Ok(req)
    }
}

/// The list parameters of the current operation, parsed and validated.
pub struct ListReq<E = crate::list::NoParams>(pub ListRequest<E>);

impl<E: DeserializeOwned + Default + Send> FromRequestParts<AppState> for ListReq<E> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let ctx = Ctx::from_request_parts(parts, state).await?;
        ctx.list_request(parts.uri.query()).map(ListReq)
    }
}

/// A JSON body: media type checked, size bounded, deserialised with the failing field named.
pub struct ApiJson<T>(pub T);

impl<T: DeserializeOwned + Send> FromRequest<AppState> for ApiJson<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &AppState) -> Result<Self, ApiError> {
        let ctype = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let essence = ctype.split(';').next().unwrap_or("").trim();
        if !essence.eq_ignore_ascii_case("application/json") {
            return Err(ApiError::new(ErrorCode::UnsupportedMediaType)
                .detail("send the body as application/json"));
        }
        let limit = state.config().max_body_bytes;
        let declared = req
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        if declared.is_some_and(|n| n > u64::try_from(limit).unwrap_or(u64::MAX)) {
            return Err(ApiError::new(ErrorCode::PayloadTooLarge));
        }
        let bytes = match Limited::new(req.into_body(), limit).collect().await {
            Ok(c) => c.to_bytes(),
            Err(e) if e.is::<LengthLimitError>() => {
                return Err(ApiError::new(ErrorCode::PayloadTooLarge));
            }
            Err(_) => {
                return Err(
                    ApiError::new(ErrorCode::BadRequest).detail("the body could not be read")
                );
            }
        };
        parse_json(&bytes).map(ApiJson)
    }
}

/// Deserialises a JSON body, naming the failing field.
pub fn parse_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ApiError> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let value: Result<T, _> = serde_path_to_error::deserialize(&mut de);
    match value {
        Ok(v) => {
            if de.end().is_err() {
                return Err(ApiError::new(ErrorCode::InvalidJson)
                    .detail("trailing characters after the JSON value"));
            }
            Ok(v)
        }
        Err(e) => {
            let path = e.path().to_string();
            let inner = e.into_inner();
            if inner.is_syntax() || inner.is_eof() || inner.is_io() {
                Err(ApiError::new(ErrorCode::InvalidJson).detail(format!(
                    "malformed JSON at line {}, column {}",
                    inner.line(),
                    inner.column()
                )))
            } else {
                let field = if path == "." {
                    String::new()
                } else {
                    clip(&path, 128)
                };
                let message = clip(&inner.to_string(), 200);
                Err(
                    ApiError::new(ErrorCode::ValidationFailed).field(FieldProblem::new(
                        Location::Body,
                        field,
                        message,
                    )),
                )
            }
        }
    }
}

/// Path parameters, with a problem document on failure.
pub struct ApiPath<T>(pub T);

impl<T: DeserializeOwned + Send> FromRequestParts<AppState> for ApiPath<T> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        match axum::extract::Path::<T>::from_request_parts(parts, state).await {
            Ok(axum::extract::Path(v)) => Ok(ApiPath(v)),
            Err(e) => Err(
                ApiError::new(ErrorCode::InvalidParameter).field(FieldProblem::new(
                    Location::Path,
                    "",
                    clip(&e.body_text(), 200),
                )),
            ),
        }
    }
}

/// Query parameters (a struct with `deny_unknown_fields`), with a problem document on failure.
pub struct ApiQuery<T>(pub T);

impl<T: DeserializeOwned + Send> FromRequestParts<AppState> for ApiQuery<T> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &AppState) -> Result<Self, ApiError> {
        let raw = parts.uri.query().unwrap_or("");
        if !crate::list::query_is_utf8(raw) {
            return Err(ApiError::new(ErrorCode::InvalidParameter)
                .detail("the query string is not UTF-8 once decoded"));
        }
        serde_urlencoded::from_str::<T>(raw)
            .map(ApiQuery)
            .map_err(|e| {
                ApiError::new(ErrorCode::InvalidParameter).field(FieldProblem::new(
                    Location::Query,
                    "",
                    clip(&e.to_string(), 200),
                ))
            })
    }
}

/// A JSON response with an `ETag`.
pub fn tagged<T: Serialize>(status: StatusCode, etag: &str, body: &T) -> Response {
    let mut resp = (status, axum::Json(body)).into_response();
    crate::etag::set_etag(resp.headers_mut(), etag);
    resp
}

fn header_problem(e: ApiError) -> Response {
    e.into_response()
}

/// The middleware every operation runs through.
async fn operation(
    State((state, spec)): State<(AppState, Arc<OperationSpec>)>,
    req: Request,
    next: Next,
) -> Response {
    let metrics = state.metrics().clone();
    let res = operation_inner(State((state, spec)), req, next).await;
    metrics.record(res.status());
    res
}

async fn operation_inner(
    State((state, spec)): State<(AppState, Arc<OperationSpec>)>,
    mut req: Request,
    next: Next,
) -> Response {
    let env = state.env().clone();
    let _permit = if spec.stream {
        None
    } else {
        match state.0.inflight.clone().try_acquire_owned() {
            Ok(p) => Some(p),
            Err(_) => return header_problem(ApiError::new(ErrorCode::Overloaded).retry_after(1)),
        }
    };
    let source = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    let addr_key = format!("addr:{}", source.map(|s| s.to_string()).unwrap_or_default());
    let now = state.now();
    let principal = if matches!(spec.access, Access::Public) {
        Principal::anonymous()
    } else {
        if !state.0.address_limiter.has_token(&addr_key, env.as_ref()) {
            return header_problem(rate_limited(1));
        }
        let from = source.map(|s| s.to_string());
        let authenticated = if matches!(spec.access, Access::FeedKey) {
            // The one route a feed key opens, and the only credential it takes.
            crate::modules::sharing::keys::authenticate(&state, req.headers(), now, from.as_deref())
                .await
                .map(|(principal, scope)| {
                    req.extensions_mut().insert(scope);
                    principal
                })
        } else if matches!(spec.access, Access::Lab) {
            // The lab worker's routes take its key and nothing else.
            let route = format!("{} {}", spec.method, spec.path);
            crate::modules::profiles::lab::authenticate(
                &state,
                req.headers(),
                now,
                from.as_deref(),
                &route,
            )
            .await
            .map(|(principal, scope)| {
                req.extensions_mut().insert(scope);
                principal
            })
        } else {
            state
                .authn()
                .authenticate(req.headers(), now, from.as_deref())
                .await
        };
        match authenticated {
            Ok(p) if p.is_authenticated() => p,
            Ok(_) => {
                let _ = state.0.address_limiter.take(&addr_key, env.as_ref());
                return header_problem(unauthenticated());
            }
            Err(e) => {
                let _ = state.0.address_limiter.take(&addr_key, env.as_ref());
                return header_problem(e);
            }
        }
    };
    if principal.is_authenticated() {
        let own = spec
            .own_rate_limit
            .then(|| format!("{}#{}", principal.id, spec.id));
        let key = own.as_deref().unwrap_or(&principal.id);
        if let Err(wait) = state.0.principal_limiter.take(key, env.as_ref()) {
            return header_problem(rate_limited(wait));
        }
    }
    let request_id = current_request_id().unwrap_or_default();
    let decision = if matches!(spec.access, Access::FeedKey) {
        Ok(Decision::FeedKey)
    } else if matches!(spec.access, Access::Lab) {
        Ok(Decision::Lab)
    } else {
        state.authz().decide(&principal, spec.access, now).await
    };
    let info = AccessInfo {
        principal: principal.id.clone(),
        operation: spec.id,
    };
    let rctx = Arc::new(RequestCtx {
        request_id,
        principal,
        decision: decision.clone().unwrap_or(Decision::Public),
        op: spec.clone(),
        source,
        audited: AtomicBool::new(false),
        checked: OnceLock::new(),
    });
    let ctx = Ctx {
        state: state.clone(),
        req: rctx.clone(),
    };
    if let Err(e) = decision {
        ctx.audit_outcome(
            AuditOutcome::Denied,
            spec.access.permissions().first().copied(),
            &e,
            None,
        )
        .await;
        let mut resp = e.into_response();
        resp.extensions_mut().insert(info);
        return resp;
    }
    if !spec.implemented {
        let mut resp = ApiError::new(ErrorCode::NotImplemented)
            .module(spec.module)
            .detail(format!(
                "`{}` is described by the contract but not implemented yet",
                spec.id
            ))
            .into_response();
        resp.extensions_mut().insert(info);
        return resp;
    }
    req.extensions_mut().insert(rctx.clone());
    let unit = Arc::new(AuditUnit::default());
    let fut = AuditUnit::scope(unit.clone(), next.run(req));
    let mut resp = if spec.stream {
        fut.await
    } else {
        match tokio::time::timeout(state.config().request_timeout, fut).await {
            Ok(r) => r,
            Err(_) => ApiError::new(ErrorCode::Timeout)
                .retry_after(1)
                .into_response(),
        }
    };
    // Records staged for a state write that did not take them: appended on success (the
    // answer is not sent until they are durable), dropped on failure (the failure record
    // below says what happened).
    let staged = unit.take();
    if !staged.is_empty()
        && resp.status().is_success()
        && let Err(e) = state.audit_log().append_many(staged).await
    {
        tracing::error!(error = %e, operation = spec.id, "audit write failed; answer withheld");
        let e = ApiError::new(ErrorCode::AuditUnavailable).retry_after(5);
        resp = e.into_response();
    }
    if spec.audit != AuditPolicy::None {
        let audited = rctx.audited.load(Ordering::SeqCst);
        let status = resp.status();
        if status.is_success() && !audited {
            tracing::error!(
                operation = spec.id,
                "audited operation returned without an audit record"
            );
            let e = ApiError::new(ErrorCode::AuditMissing);
            ctx.audit_outcome(AuditOutcome::Failed, None, &e, Some(e.status()))
                .await;
            resp = e.into_response();
        } else if !status.is_success() {
            let code = resp
                .extensions()
                .get::<ErrorCode>()
                .copied()
                .unwrap_or(ErrorCode::Internal);
            let e = ApiError::new(code);
            let outcome = if status == StatusCode::FORBIDDEN {
                AuditOutcome::Denied
            } else {
                AuditOutcome::Failed
            };
            let unrecorded = if spec.counts_refusals {
                let bound = state.config().rate_max_keys;
                state.0.refusals.take(&ctx.caller(), state.now(), bound)
            } else {
                Some(0)
            };
            if let Some(n) = unrecorded {
                ctx.audit_refusal(outcome, &e, status, n).await;
            }
        }
    }
    resp.extensions_mut().insert(info);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authz::Access;
    use crate::contract::{ModuleInfo, ModuleStatus, Op};
    use axum::body::Body;
    use http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    /// Every built-in operation is implemented, so this keeps the contract-only path (an
    /// operation the contract describes before a module serves it) exercised: it answers 501
    /// `not_implemented` naming its module, after authentication, and says so in the contract.
    #[tokio::test]
    async fn contract_only_operations_answer_501_naming_their_module() {
        let env: Arc<dyn Env> = Arc::new(rsh_base::TestEnv::new(1_767_225_600, 7));
        let info = ModuleInfo {
            name: "later",
            title: "Later",
            description: "Test-only module with a contract-only operation.",
            status: ModuleStatus::Contract,
        };
        let app = ApiBuilder::new(env, ApiConfig::default())
            .with_module(info, |r| {
                r.stub(
                    Op::get("/api/v1/later/thing", "getLaterThing", Access::Public)
                        .summary("A thing served later")
                        .ok::<serde_json::Value>(200, "The thing."),
                );
                r.stub(
                    Op::get(
                        "/api/v1/later/secret",
                        "getLaterSecret",
                        Access::Permission(crate::authz::Permission::Read),
                    )
                    .summary("A protected thing served later")
                    .ok::<serde_json::Value>(200, "The thing."),
                );
            })
            .build()
            .expect("build");
        let call = |path: &'static str| {
            let router = app.router();
            async move {
                let resp = router
                    .oneshot(Request::get(path).body(Body::empty()).expect("request"))
                    .await
                    .expect("infallible");
                let status = resp.status();
                let body = resp.into_body().collect().await.expect("body").to_bytes();
                let json: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                (status, json)
            }
        };
        let (status, body) = call("/api/v1/later/thing").await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{body}");
        assert_eq!(body["code"], "not_implemented");
        assert!(body.to_string().contains("later"), "{body}");
        assert!(body.to_string().contains("getLaterThing"), "{body}");
        // Authentication still comes first.
        let (status, body) = call("/api/v1/later/secret").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        let doc = app.state().contract();
        let op = &doc["paths"]["/api/v1/later/thing"]["get"];
        assert_eq!(op["x-rsh-implemented"], false);
        assert!(op["responses"]["501"].is_object(), "{op}");
        let spec = app
            .state()
            .operations()
            .iter()
            .find(|o| o.id == "getLaterThing")
            .cloned()
            .expect("registered");
        assert!(!spec.implemented);
    }
}
