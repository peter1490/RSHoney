//! The Replica runtime: one compiled bundle instantiated for one decoy.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::{
    AuthDecision, AuthPolicy, CapturedCredential, CapturedSecret, ConnInfo, Env, Mechanism,
    RejectAll, TokenExchangeFactory, TokenStep, random_array, unix_seconds,
};

use crate::auth::{self, ExchangeTable, NcCheck, NonceCheck, NonceCounts};
use crate::bundle::Bundle;
use crate::cond::{AuthPhase, AuthRecord, EvalInput, RequestCounts};
use crate::error::{InstantiateError, RenderError, StateError};
use crate::extras::{AuthVerdict, RequestExtras};
use crate::form::{HostForm, RequestShape};
use crate::generators::{Gen, TimeSource, fact_time_nanos, sha256_hex};
use crate::hooks::{
    HandlerAnswer, HandlerCall, HandlerHost, HandlerMutation, HandlerScope, HandlerState,
    HandlerToken, HandlerValue, HoneytokenRequest, HoneytokenSource,
};
use crate::model::{
    CompiledAction, CompiledBody, CompiledCredential, CompiledFlow, CompiledInterim,
    CompiledProfile, CompiledResponse, CompiledRoute, CompiledScheme, CompiledVar, FramingTemplate,
    HeaderTemplate, HttpTemplate, RouteKey,
};
use crate::plan::{
    Annotations, ChunkPlan, ConnectionDisposition, CredentialAttempt, EarlyAnswer, Framing,
    HandoffDescriptor, HoneytokenEmission, HttpMessage, InterimResponse, MatchTier, Miss,
    MissReason, Outcome, PlannedHeader, PlannedMessage, ResponsePlan, ResponseSource, StateChange,
    VulnAnnotation, parse_status_code,
};
use crate::range::byte_range;
use crate::render::{
    AuthSummary, RenderCarry, RenderCtx, RenderEnv, ScopeIds, StateTtls, fact_is_scalar,
};
use crate::request::{HttpRequestView, RequestParts, canonical_target, parse_basic};
use crate::spec::{
    AuthFailureSpec, CountScopeSpec, DigestQopSpec, FieldSourceSpec, FlowScopeSpec,
    InterimPhaseSpec, SplitDomainSpec, StageSpec, TokenMechanismSpec, ValueScope,
};
use crate::state::{FlowInstance, FlowValue, StateKey, StateStore};
use crate::template::{Source, Template, VarId};

/// Services the runtime calls.
#[derive(Clone)]
pub struct RuntimeDeps {
    /// Time and randomness.
    pub env: Arc<dyn Env>,
    /// Flow instances, stable variables, counters.
    pub store: Arc<dyn StateStore>,
    /// Verdict on extracted credentials.
    pub auth: Arc<dyn AuthPolicy>,
    /// Honeytoken values.
    pub honeytokens: Option<Arc<dyn HoneytokenSource>>,
    /// Handler execution.
    pub handlers: Option<Arc<dyn HandlerHost>>,
    /// Multi-leg authentication (NTLM, Negotiate) for `token_exchange` extractors.
    pub token_exchange: Option<Arc<dyn TokenExchangeFactory>>,
    /// Render the value the captured instance had for every variable that records one
    /// (`with_reference_values`).
    pub reference_values: bool,
}

impl RuntimeDeps {
    /// `env` and `store`; every credential rejected; no honeytokens; no handlers; no token
    /// exchange.
    pub fn new(env: Arc<dyn Env>, store: Arc<dyn StateStore>) -> Self {
        Self {
            env,
            store,
            auth: Arc::new(RejectAll),
            honeytokens: None,
            handlers: None,
            token_exchange: None,
            reference_values: false,
        }
    }

    /// Makes the runtime stand in for the captured instance of the reference: every variable
    /// with a `reference` value renders it. For comparing a replica with captures; a decoy that
    /// serves attackers draws its own values.
    pub fn with_reference_values(mut self) -> Self {
        self.reference_values = true;
        self
    }

    /// Sets the auth policy.
    pub fn with_auth(mut self, auth: Arc<dyn AuthPolicy>) -> Self {
        self.auth = auth;
        self
    }

    /// Sets the honeytoken source.
    pub fn with_honeytokens(mut self, h: Arc<dyn HoneytokenSource>) -> Self {
        self.honeytokens = Some(h);
        self
    }

    /// Sets the handler host.
    pub fn with_handlers(mut self, h: Arc<dyn HandlerHost>) -> Self {
        self.handlers = Some(h);
        self
    }

    /// Sets the token-exchange factory (NTLM, Negotiate over HTTP).
    pub fn with_token_exchange(mut self, f: Arc<dyn TokenExchangeFactory>) -> Self {
        self.token_exchange = Some(f);
        self
    }
}

impl fmt::Debug for RuntimeDeps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeDeps")
            .field("honeytokens", &self.honeytokens.is_some())
            .field("handlers", &self.handlers.is_some())
            .field("token_exchange", &self.token_exchange.is_some())
            .finish_non_exhaustive()
    }
}

/// Per-decoy configuration.
#[derive(Clone, Debug, Default)]
pub struct DecoyConfig {
    pub decoy_id: String,
    /// The persona fact sheet.
    pub facts: serde_json::Value,
    /// Vuln packs enabled on this decoy.
    pub enabled_packs: Vec<String>,
    pub state_ttls: StateTtls,
}

/// Who sent the request.
#[derive(Clone, Copy, Debug)]
pub struct RequestContext<'a> {
    pub conn: &'a ConnInfo,
    /// Attributed actor. When absent, the peer address stands in.
    pub actor: Option<&'a str>,
}

/// Inputs of [`Runtime::render_text`].
#[derive(Clone, Copy, Debug, Default)]
pub struct TextRequest<'a> {
    pub conn: Option<&'a ConnInfo>,
    pub actor: Option<&'a str>,
    /// Values readable as `${in.<name>}`.
    pub inputs: &'a [(&'a str, &'a [u8])],
}

/// A rendered piece of seeded content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeededFile {
    pub id: String,
    /// Path in the persona's virtual filesystem.
    pub path: String,
    pub content: Bytes,
    pub metadata: serde_json::Value,
    pub honeytokens: Vec<HoneytokenEmission>,
}

/// A profile instantiated for one decoy.
pub struct Runtime {
    bundle: Arc<Bundle>,
    decoy_id: String,
    facts: serde_json::Value,
    pack_enabled: Vec<bool>,
    deps: RuntimeDeps,
    ttls: StateTtls,
    exact: HashMap<(usize, Vec<u8>, Vec<u8>), Vec<usize>>,
    /// `exact_rendered` routes whose target reads the local address, by layer.
    rendered: Vec<Vec<usize>>,
    parametric: Vec<Vec<usize>>,
    class: Vec<Vec<usize>>,
    /// Some route answers before the body (`before_body`).
    early: bool,
    /// Some route has an interim response sent before the body (`before: body`).
    head_interim: bool,
    /// Token exchanges in progress.
    exchanges: ExchangeTable,
    /// Nonce counts of the Digest extractors that track them, by credential extractor.
    nonce_counts: Vec<Option<NonceCounts>>,
    /// Key of the Digest nonces this instance issues, drawn from the environment on first use so
    /// that a profile without Digest extractors draws no key material (and its random stream,
    /// hence every generated value, is the same as without the feature).
    nonce_key: OnceLock<[u8; 32]>,
    /// Rendered Digest realm, by credential extractor (empty for other extractors).
    realms: Vec<Vec<u8>>,
    /// Texts (by index) whose rendering depends on nothing but facts and literals.
    text_cacheable: Vec<bool>,
    /// Same for seeded content, by pack then item.
    seeded_cacheable: Vec<Vec<bool>>,
    /// Rendered deterministic texts and seeded content.
    cache: Mutex<HashMap<CacheKey, Bytes>>,
}

impl fmt::Debug for Runtime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Runtime")
            .field("profile", &self.bundle.id())
            .field("decoy", &self.decoy_id)
            .field("packs", &self.enabled_packs().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// Does `build` match an `affected_builds` entry (exact, or prefix when it ends in `*`)?
pub(crate) fn build_matches(pattern: &str, build: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => build.starts_with(prefix),
        None => pattern == build,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum CacheKey {
    Text(usize),
    Seeded(usize, usize),
}

enum Selection {
    Found {
        route: usize,
        tier: MatchTier,
        source: ResponseSource,
        params: Vec<(String, Vec<u8>)>,
    },
    NotFound {
        reason: MissReason,
        layer: Option<usize>,
        degraded: Option<usize>,
        near: Vec<String>,
    },
}

/// Credentials extracted from one request.
#[derive(Clone, Debug, Default)]
struct Extracted {
    attempts: Vec<CredentialAttempt>,
    records: Vec<AuthRecord>,
    summary: AuthSummary,
    /// Extractors already evaluated for this request.
    done: Vec<usize>,
}

/// Which extractors a pass evaluates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExtractPass {
    /// Extractors that read only the head ([`Runtime::check_head`]).
    Head,
    /// Everything not evaluated yet.
    Rest,
}

/// Flow instances as loaded, with the stored values they came from (for compare-and-swap).
#[derive(Clone, Debug, Default)]
struct LoadedFlows {
    inst: Vec<FlowInstance>,
    raw: Vec<Option<serde_json::Value>>,
}

/// What a request head showed, carried from [`Runtime::check_head`] to
/// [`Runtime::respond_after_head`]: credentials found in the head (a token exchange is
/// stepped exactly once per request) and the request counts.
#[derive(Clone)]
pub struct HeadCheck {
    extracted: Extracted,
    counts: Option<RequestCounts>,
    /// Interim responses due before the body is read (`before: body`).
    interim: Vec<InterimResponse>,
    /// What the answer starts from: whether `before: body` interim responses were
    /// considered on the head, and stateful values drawn for them.
    prelude: Prelude,
}

impl HeadCheck {
    /// Interim responses to write now, before reading the body (`100 Continue` and other
    /// `interim/*.yaml` entries with `before: body`), in order. Empty when there is none.
    /// [`Runtime::respond_after_head`] does not repeat them.
    pub fn interim(&self) -> &[InterimResponse] {
        &self.interim
    }
}

impl fmt::Debug for HeadCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeadCheck")
            .field("credentials", &self.extracted.attempts.len())
            .field("counted", &self.counts.is_some())
            .field("interim", &self.interim.len())
            .finish_non_exhaustive()
    }
}

/// What an answer starts from besides the request.
#[derive(Clone, Debug, Default)]
struct Prelude {
    /// `before: body` interim responses were considered by [`Runtime::check_head`]: the
    /// answer does not include them.
    head_interim_done: bool,
    /// Stateful values and honeytokens drawn on the head.
    carry: RenderCarry,
}

/// Result of [`Runtime::check_head`].
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum HeadOutcome {
    /// Answer now, before the body ([`EarlyAnswer::body`] says what becomes of it).
    Answer(EarlyAnswer),
    /// Read the body, then call [`Runtime::respond_after_head`] with this.
    Continue(HeadCheck),
}

/// A handler's answer once its effects are resolved.
struct HandlerOutput {
    message: Option<PlannedMessage>,
    connection: ConnectionDisposition,
    events: Vec<(String, String)>,
    emissions: Vec<HoneytokenEmission>,
    mutations: Vec<HandlerMutation>,
    latency: Option<usize>,
    tags: Vec<String>,
    state: HandlerState,
    /// Stored session and actor maps the state came from.
    state_raw: [Option<serde_json::Value>; 2],
}

/// Most chunks one answer is split into; the remainder goes in the last chunk.
const MAX_CHUNKS: usize = 1 << 16;

/// Name of the request counters.
const REQUEST_COUNT: &str = "count/requests";

/// The chunks of a body of `len` bytes: `sizes`, then pieces of `rest` bytes, then `tail`,
/// which keeps the end of the body however long what comes before it is.
fn chunk_sizes(len: usize, sizes: &[usize], rest: usize, tail: &[usize]) -> Vec<usize> {
    let mut out = Vec::new();
    let held = tail
        .iter()
        .fold(0usize, |n, &s| n.saturating_add(s))
        .min(len);
    let mut remaining = len - held;
    for &s in sizes {
        if remaining == 0 || out.len() + 1 >= MAX_CHUNKS {
            break;
        }
        let n = s.min(remaining);
        out.push(n);
        remaining -= n;
    }
    while remaining > 0 {
        let n = if rest == 0 || out.len() + 1 >= MAX_CHUNKS {
            remaining
        } else {
            rest.min(remaining)
        };
        out.push(n);
        remaining -= n;
    }
    let mut remaining = held;
    for &s in tail {
        if remaining == 0 || out.len() >= MAX_CHUNKS {
            break;
        }
        let n = s.min(remaining);
        out.push(n);
        remaining -= n;
    }
    out
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn state_failed(e: impl fmt::Display) -> MissReason {
    MissReason::StateUnavailable {
        error: e.to_string(),
    }
}

fn count_value_scope(s: CountScopeSpec) -> ValueScope {
    match s {
        CountScopeSpec::Session => ValueScope::Session,
        CountScopeSpec::Actor => ValueScope::Actor,
        CountScopeSpec::Decoy => ValueScope::Decoy,
    }
}

fn handler_value_scope(s: HandlerScope) -> ValueScope {
    match s {
        HandlerScope::Session => ValueScope::Session,
        HandlerScope::Actor => ValueScope::Actor,
    }
}

/// Number of chunks [`HttpMessage::wire_bytes`] writes for `body_len` bytes.
fn chunk_count(c: &ChunkPlan, body_len: usize) -> usize {
    let mut covered = 0usize;
    let mut n = 0usize;
    for &s in &c.sizes {
        let take = s.min(body_len.saturating_sub(covered));
        if take > 0 {
            n += 1;
            covered += take;
        }
    }
    n + usize::from(covered < body_len)
}

/// Replaces every occurrence of `needle` in `hay`; `None` when there is none.
fn replace_all(hay: &[u8], needle: &[u8], with: &[u8]) -> Option<Vec<u8>> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    let mut out = Vec::with_capacity(hay.len());
    let mut i = 0usize;
    let mut hit = false;
    while i < hay.len() {
        if hay.get(i..i + needle.len()) == Some(needle) {
            out.extend_from_slice(with);
            i += needle.len();
            hit = true;
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    hit.then_some(out)
}

/// Whether a template's value depends only on persona facts and literals.
fn template_fixed(c: &CompiledProfile, t: &Template, depth: u32) -> bool {
    let mut ok = true;
    t.walk(&mut |s| ok &= source_fixed(c, s, depth));
    ok
}

fn source_fixed(c: &CompiledProfile, s: &Source, depth: u32) -> bool {
    match s {
        Source::Fact(_) => true,
        Source::Var(id) => var_fixed(c, *id, depth),
        _ => false,
    }
}

fn var_fixed(c: &CompiledProfile, id: VarId, depth: u32) -> bool {
    if depth > c.limits.max_eval_depth {
        return false;
    }
    let Some(v) = c.vars.get(id) else {
        return false;
    };
    if v.stateful() {
        return false;
    }
    match &v.generator {
        Gen::Literal(_) | Gen::Fact(_) | Gen::FileTime { .. } => true,
        Gen::Template(t) | Gen::Digest { of: t, .. } => template_fixed(c, t, depth + 1),
        _ => false,
    }
}

fn body_fixed(c: &CompiledProfile, b: &CompiledBody) -> bool {
    let mut ok = true;
    crate::model::walk_body(b, &c.packs, &mut |s| ok &= source_fixed(c, s, 0));
    ok
}

impl Runtime {
    /// Instantiates `bundle` for a decoy: checks pack coherence and persona facts, and builds
    /// the matching indices.
    pub fn new(
        bundle: Arc<Bundle>,
        config: DecoyConfig,
        deps: RuntimeDeps,
    ) -> Result<Runtime, InstantiateError> {
        let c = &bundle.compiled;
        let build = &bundle.spec().product.build;
        let mut pack_enabled = vec![false; c.packs.len()];
        for name in &config.enabled_packs {
            let Some(pi) = c.packs.iter().position(|p| &p.spec.id == name) else {
                return Err(InstantiateError::UnknownPack(name.clone()));
            };
            let spec = &c.packs[pi].spec;
            if !spec.affected_builds.iter().any(|a| build_matches(a, build)) {
                return Err(InstantiateError::IncoherentPack {
                    pack: name.clone(),
                    build: build.clone(),
                    affected: spec.affected_builds.clone(),
                });
            }
            pack_enabled[pi] = true;
        }
        let enabled =
            |p: Option<usize>| p.is_none_or(|i| pack_enabled.get(i).copied().unwrap_or(false));

        // Persona facts.
        let mut missing = Vec::new();
        for r in &c.fact_refs {
            if enabled(r.pack) && !fact_is_scalar(&config.facts, &r.path) {
                missing.push((r.path.dotted.clone(), r.location.clone()));
            }
        }
        for v in &c.vars {
            if !enabled(var_pack(c, v)) {
                continue;
            }
            let time_fact = match &v.generator {
                Gen::FileTime {
                    from: TimeSource::Fact(p),
                    ..
                }
                | Gen::Uptime {
                    boot: TimeSource::Fact(p),
                    ..
                } => Some(p),
                _ => None,
            };
            if let Some(p) = time_fact
                && p.lookup(&config.facts).and_then(fact_time_nanos).is_none()
            {
                missing.push((format!("{} (as a time)", p.dotted), v.location.clone()));
            }
        }
        // The facts conditions compare fields with: scalars or lists of scalars.
        for r in c.routes.iter().filter(|r| enabled(r.pack)) {
            let mut paths = Vec::new();
            if let Some(when) = &r.when {
                when.fact_paths(&mut paths);
            }
            for p in paths {
                let known = match p.lookup(&config.facts) {
                    Some(serde_json::Value::Array(all)) => all
                        .iter()
                        .all(|v| crate::template::scalar_bytes(v).is_some()),
                    Some(v) => crate::template::scalar_bytes(v).is_some(),
                    None => false,
                };
                if !known {
                    let at = crate::error::Location::new("", format!("route {}", r.id));
                    missing.push((p.dotted.clone(), at));
                }
            }
        }
        if !missing.is_empty() {
            missing.sort_by(|a, b| a.0.cmp(&b.0));
            missing.dedup_by(|a, b| a.0 == b.0);
            return Err(InstantiateError::MissingFacts(missing));
        }

        // Indices.
        let mut order: Vec<usize> = (0..c.routes.len())
            .filter(|&i| c.routes.get(i).is_some_and(|r| enabled(r.pack)))
            .collect();
        order.sort_by_key(|&i| {
            let r = &c.routes[i];
            (r.pack.is_none(), std::cmp::Reverse(r.priority), r.order)
        });
        let mut exact: HashMap<(usize, Vec<u8>, Vec<u8>), Vec<usize>> = HashMap::new();
        let mut rendered = vec![Vec::new(); c.layers.len()];
        let mut parametric = vec![Vec::new(); c.layers.len()];
        let mut class = vec![Vec::new(); c.layers.len()];
        // Targets rendered from facts (`exact_rendered`): no request, no state.
        let ids = ScopeIds {
            decoy: config.decoy_id.clone(),
            profile: bundle.id().to_owned(),
            ..ScopeIds::default()
        };
        let render_env = RenderEnv {
            env: deps.env.as_ref(),
            facts: &config.facts,
            vars: &c.vars,
            encoders: &c.encoders,
            honeytokens: &c.honeytokens,
            honeytoken_source: None,
            limits: &c.limits,
            pin_reference: deps.reference_values,
        };
        let mut unrendered = Vec::new();
        for i in order {
            let r = &c.routes[i];
            match &r.key {
                RouteKey::Exact { method, target } => exact
                    .entry((r.layer, method.clone(), target.clone()))
                    .or_default()
                    .push(i),
                RouteKey::ExactRendered {
                    per_connection: true,
                    ..
                } => {
                    if let Some(v) = rendered.get_mut(r.layer) {
                        v.push(i);
                    }
                }
                RouteKey::ExactRendered { method, target, .. } => {
                    match RenderCtx::new(render_env, &ids).render(target) {
                        Ok(t) => exact
                            .entry((r.layer, method.clone(), t))
                            .or_default()
                            .push(i),
                        Err(e) => unrendered.push((
                            format!("target of route `{}` ({e})", r.id),
                            crate::error::Location::default(),
                        )),
                    }
                }
                RouteKey::Parametric { .. } => {
                    if let Some(v) = parametric.get_mut(r.layer) {
                        v.push(i);
                    }
                }
                RouteKey::Class { .. } => {
                    if let Some(v) = class.get_mut(r.layer) {
                        v.push(i);
                    }
                }
            }
        }
        // Digest realms, rendered from facts once.
        let mut realms = Vec::with_capacity(c.credentials.len());
        for x in &c.credentials {
            match &x.scheme {
                Some(CompiledScheme::Digest { realm, .. }) => {
                    match RenderCtx::new(render_env, &ids).render(realm) {
                        Ok(r) => realms.push(r),
                        Err(e) => {
                            unrendered.push((
                                format!("realm of extractor `{}` ({e})", x.id),
                                crate::error::Location::default(),
                            ));
                            realms.push(Vec::new());
                        }
                    }
                }
                _ => realms.push(Vec::new()),
            }
        }
        if !unrendered.is_empty() {
            return Err(InstantiateError::MissingFacts(unrendered));
        }
        let early = c.routes.iter().any(|r| r.before_body.is_some());
        let head_interim = c
            .routes
            .iter()
            .any(|r| r.interim.iter().any(|i| i.phase == InterimPhaseSpec::Body));
        let nonce_counts = c
            .credentials
            .iter()
            .map(|x| match &x.scheme {
                Some(CompiledScheme::Digest {
                    nonce_count: Some(nc),
                    ..
                }) => Some(NonceCounts::new(nc.max_nonces, nc.mode)),
                _ => None,
            })
            .collect();
        let text_cacheable = c
            .texts
            .values()
            .map(|(t, _)| template_fixed(c, t, 0))
            .collect();
        let seeded_cacheable = c
            .packs
            .iter()
            .map(|p| p.seeded.iter().map(|s| body_fixed(c, &s.body)).collect())
            .collect();
        Ok(Runtime {
            early,
            head_interim,
            nonce_counts,
            decoy_id: config.decoy_id,
            facts: config.facts,
            pack_enabled,
            ttls: config.state_ttls,
            exchanges: ExchangeTable::new(c.limits.max_auth_exchanges),
            deps,
            exact,
            rendered,
            parametric,
            class,
            nonce_key: OnceLock::new(),
            realms,
            text_cacheable,
            seeded_cacheable,
            cache: Mutex::new(HashMap::new()),
            bundle,
        })
    }

    /// Key of the Digest nonces, drawn on first use (see the field).
    fn nonce_key(&self) -> &[u8; 32] {
        self.nonce_key
            .get_or_init(|| random_array::<32>(self.deps.env.as_ref()))
    }

    /// The bundle.
    pub fn bundle(&self) -> &Arc<Bundle> {
        &self.bundle
    }

    /// The decoy identifier.
    pub fn decoy_id(&self) -> &str {
        &self.decoy_id
    }

    /// Enabled vuln packs.
    pub fn enabled_packs(&self) -> impl Iterator<Item = &str> {
        self.bundle
            .compiled
            .packs
            .iter()
            .zip(&self.pack_enabled)
            .filter(|(_, e)| **e)
            .map(|(p, _)| p.spec.id.as_str())
    }

    fn compiled(&self) -> &CompiledProfile {
        &self.bundle.compiled
    }

    fn pack_on(&self, p: Option<usize>) -> bool {
        p.is_none_or(|i| self.pack_enabled.get(i).copied().unwrap_or(false))
    }

    fn render_env(&self) -> RenderEnv<'_> {
        let c = self.compiled();
        RenderEnv {
            env: self.deps.env.as_ref(),
            facts: &self.facts,
            vars: &c.vars,
            encoders: &c.encoders,
            honeytokens: &c.honeytokens,
            honeytoken_source: self.deps.honeytokens.as_deref(),
            limits: &c.limits,
            pin_reference: self.deps.reference_values,
        }
    }

    fn scope_ids(&self, conn: Option<&ConnInfo>, actor: Option<&str>) -> ScopeIds {
        ScopeIds {
            decoy: self.decoy_id.clone(),
            profile: self.bundle.id().to_owned(),
            session: conn.map(|c| c.session_id.clone()).unwrap_or_default(),
            actor: match (actor, conn) {
                (Some(a), _) => a.to_owned(),
                (None, Some(c)) => format!("peer:{}", c.peer.ip()),
                (None, None) => String::new(),
            },
        }
    }

    fn flow_key(&self, ids: &ScopeIds, f: &CompiledFlow) -> StateKey {
        let scope = match f.scope {
            FlowScopeSpec::Session => ValueScope::Session,
            FlowScopeSpec::Actor => ValueScope::Actor,
            FlowScopeSpec::Decoy => ValueScope::Decoy,
        };
        ids.key(scope, format!("flow/{}", f.id))
    }

    fn flow_ttl(&self, f: &CompiledFlow) -> Option<Duration> {
        f.ttl.or(match f.scope {
            FlowScopeSpec::Session => self.ttls.session,
            FlowScopeSpec::Actor => self.ttls.actor,
            FlowScopeSpec::Decoy => self.ttls.decoy,
        })
    }

    fn initial_instance(f: &CompiledFlow, now: u64) -> FlowInstance {
        FlowInstance {
            state: f.initial.clone(),
            vars: f.vars.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            entered_at: now,
        }
    }

    fn expire(f: &CompiledFlow, mut inst: FlowInstance, now: u64) -> FlowInstance {
        for _ in 0..=f.states.len() {
            let Some(st) = f.states.get(&inst.state) else {
                return Self::initial_instance(f, now);
            };
            let Some(exp) = st.expires_after_secs else {
                break;
            };
            if now.saturating_sub(inst.entered_at) < exp {
                break;
            }
            for v in &st.reset_on_expiry {
                if let Some(init) = f.vars.get(v) {
                    inst.vars.insert(v.clone(), init.clone());
                }
            }
            inst.entered_at = inst.entered_at.saturating_add(exp);
            inst.state = st.then.clone().unwrap_or_else(|| f.initial.clone());
        }
        inst
    }

    /// One flow instance (expired as needed) and the stored value it came from.
    async fn load_flow(
        &self,
        ids: &ScopeIds,
        f: &CompiledFlow,
        now: u64,
    ) -> Result<(FlowInstance, Option<serde_json::Value>), StateError> {
        if !self.pack_on(f.pack) {
            return Ok((Self::initial_instance(f, now), None));
        }
        let stored = self.deps.store.get(&self.flow_key(ids, f)).await?;
        let mut inst = stored
            .clone()
            .and_then(|v| serde_json::from_value::<FlowInstance>(v).ok())
            .filter(|i| f.states.contains_key(&i.state))
            .unwrap_or_else(|| Self::initial_instance(f, now));
        for (k, v) in &f.vars {
            inst.vars.entry(k.clone()).or_insert_with(|| v.clone());
        }
        Ok((Self::expire(f, inst, now), stored))
    }

    async fn load_flows(&self, ids: &ScopeIds, now: u64) -> Result<LoadedFlows, StateError> {
        let c = self.compiled();
        let mut out = LoadedFlows {
            inst: Vec::with_capacity(c.flows.len()),
            raw: Vec::with_capacity(c.flows.len()),
        };
        for f in &c.flows {
            let (inst, raw) = self.load_flow(ids, f, now).await?;
            out.inst.push(inst);
            out.raw.push(raw);
        }
        Ok(out)
    }

    /// The request counts the profile's `request_count` conditions read: this request is
    /// counted (`increment`), or the next value is only read.
    async fn count_requests(
        &self,
        ids: &ScopeIds,
        increment: bool,
    ) -> Result<RequestCounts, StateError> {
        let c = self.compiled();
        let mut out = RequestCounts::default();
        for &scope in &c.count_scopes {
            let vs = count_value_scope(scope);
            let key = ids.key(vs, REQUEST_COUNT.to_owned());
            let n = if increment {
                self.deps
                    .store
                    .increment(&key, 1, self.ttls.for_scope(vs))
                    .await?
            } else {
                self.deps
                    .store
                    .get(&key)
                    .await?
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0)
                    .saturating_add(1)
            };
            out.set(scope, n);
        }
        Ok(out)
    }

    fn field(&self, parts: &RequestParts<'_>, src: &FieldSourceSpec) -> Option<Vec<u8>> {
        let max = self.compiled().limits.max_reflect_bytes;
        let v: Option<Vec<u8>> = match src {
            FieldSourceSpec::Form(n) => {
                RequestParts::field(parts.form(), n.as_bytes()).map(<[u8]>::to_vec)
            }
            FieldSourceSpec::Query(n) => {
                RequestParts::field(parts.query_params(), n.as_bytes()).map(<[u8]>::to_vec)
            }
            FieldSourceSpec::Header(n) => parts
                .header(&n.as_bytes().to_ascii_lowercase())
                .map(<[u8]>::to_vec),
            FieldSourceSpec::Cookie(n) => {
                RequestParts::field(parts.cookies(), n.as_bytes()).map(<[u8]>::to_vec)
            }
            FieldSourceSpec::Json(n) => parts.json_member(n),
            FieldSourceSpec::BasicUsername => parts
                .header(b"authorization")
                .and_then(parse_basic)
                .map(|(u, _)| u),
            FieldSourceSpec::BasicPassword => parts
                .header(b"authorization")
                .and_then(parse_basic)
                .map(|(_, p)| p),
        };
        v.map(|mut v| {
            v.truncate(max);
            v
        })
    }

    /// Records a verdict.
    fn note_verdict(
        out: &mut Extracted,
        index: usize,
        x: &CompiledCredential,
        credential: CapturedCredential,
        decision: AuthDecision,
        user: Option<Vec<u8>>,
        domain: Option<Vec<u8>>,
    ) {
        let accepted = matches!(decision, AuthDecision::Accept { .. });
        if out.summary.username.is_none() {
            out.summary.username = user;
            out.summary.domain = domain;
        }
        if let AuthDecision::Accept { principal } = &decision {
            out.summary
                .principal
                .get_or_insert_with(|| principal.as_bytes().to_vec());
        }
        out.records.push(AuthRecord {
            extractor: index,
            accepted,
            phase: AuthPhase::Done,
            failure: None,
        });
        out.attempts.push(CredentialAttempt {
            extractor: x.id.clone(),
            credential,
            decision,
        });
    }

    fn note_phase(
        out: &mut Extracted,
        index: usize,
        phase: AuthPhase,
        failure: Option<AuthFailureSpec>,
    ) {
        out.records.push(AuthRecord {
            extractor: index,
            accepted: false,
            phase,
            failure,
        });
    }

    /// Records a verdict the engine reached itself ([`RequestExtras`]).
    fn take_verdict(out: &mut Extracted, index: usize, x: &CompiledCredential, v: &AuthVerdict) {
        match v {
            AuthVerdict::Decided {
                credential,
                decision,
            } => {
                let user = credential.username.as_ref().map(|u| u.as_bytes().to_vec());
                let domain = credential.domain.as_ref().map(|d| d.as_bytes().to_vec());
                Self::note_verdict(
                    out,
                    index,
                    x,
                    credential.clone(),
                    decision.clone(),
                    user,
                    domain,
                );
            }
            AuthVerdict::Challenged { challenge } => {
                out.summary
                    .challenge
                    .get_or_insert_with(|| challenge.clone());
                Self::note_phase(out, index, AuthPhase::Challenge, None);
            }
            AuthVerdict::Failed { failure } => {
                Self::note_phase(out, index, AuthPhase::Failed, Some(*failure));
            }
        }
    }

    /// Whether a Digest extractor's response uses `qop=auth-int` (it then waits for the body).
    fn digest_needs_body(&self, parts: &RequestParts<'_>, x: &CompiledCredential) -> bool {
        let Some(CompiledScheme::Digest { scheme, header, .. }) = &x.scheme else {
            return false;
        };
        let max = self.compiled().limits.max_auth_token_bytes;
        parts
            .header(header)
            .and_then(|v| auth::strip_scheme(v, scheme))
            .filter(|r| r.len() <= max)
            .and_then(auth::parse_digest)
            .is_some_and(|p| {
                p.qop
                    .as_deref()
                    .is_some_and(|q| q.eq_ignore_ascii_case(b"auth-int"))
            })
    }

    /// Evaluates the extractors `pass` selects that were not evaluated yet, adding to `out`.
    #[allow(clippy::too_many_arguments)]
    async fn extract_credentials(
        &self,
        parts: &RequestParts<'_>,
        conn: &ConnInfo,
        flows: &[FlowInstance],
        counts: RequestCounts,
        now: u64,
        pass: ExtractPass,
        extras: &RequestExtras,
        out: &mut Extracted,
    ) {
        let c = self.compiled();
        let input = EvalInput {
            req: parts,
            conn,
            params: &[],
            flows,
            auth: &[],
            facts: &self.facts,
            counts,
        };
        for (i, x) in c.credentials.iter().enumerate() {
            if out.done.contains(&i) {
                continue;
            }
            let verdict = x
                .verdict_mechanism
                .as_deref()
                .and_then(|m| extras.verdict_for(m));
            let selected = match pass {
                ExtractPass::Head => {
                    x.head_only
                        && match &x.scheme {
                            // Without a verdict yet, wait for the one given with the body.
                            Some(CompiledScheme::External) => verdict.is_some(),
                            Some(CompiledScheme::Digest { .. }) => {
                                !self.digest_needs_body(parts, x)
                            }
                            _ => true,
                        }
                }
                ExtractPass::Rest => true,
            };
            if !selected {
                continue;
            }
            out.done.push(i);
            if !x.when.eval(&input) {
                continue;
            }
            if let Some(v) = verdict {
                Self::take_verdict(out, i, x, v);
                continue;
            }
            match &x.scheme {
                None => self.extract_fields(parts, conn, i, x, out).await,
                Some(CompiledScheme::TokenExchange {
                    mechanism,
                    scheme,
                    header,
                    service,
                }) => {
                    self.extract_token(
                        parts,
                        conn,
                        i,
                        x,
                        (mechanism, scheme, header, service),
                        out,
                    )
                    .await;
                }
                Some(CompiledScheme::Digest { .. }) => {
                    self.extract_digest(parts, conn, i, x, now, out).await;
                }
                // Only a supplied verdict feeds it.
                Some(CompiledScheme::External) => {}
            }
        }
    }

    async fn extract_fields(
        &self,
        parts: &RequestParts<'_>,
        conn: &ConnInfo,
        i: usize,
        x: &CompiledCredential,
        out: &mut Extracted,
    ) {
        let mut user = x.username.as_ref().and_then(|s| self.field(parts, s));
        let pass = x.password.as_ref().and_then(|s| self.field(parts, s));
        let mut domain = x.domain.as_ref().and_then(|s| self.field(parts, s));
        if user.is_none() && pass.is_none() {
            return;
        }
        if let Some(u) = &user {
            let split = match x.split_domain {
                SplitDomainSpec::None => None,
                SplitDomainSpec::Backslash => u
                    .iter()
                    .position(|&b| b == b'\\')
                    .map(|p| (u[..p].to_vec(), u[p + 1..].to_vec())),
                SplitDomainSpec::At => u
                    .iter()
                    .rposition(|&b| b == b'@')
                    .map(|p| (u[p + 1..].to_vec(), u[..p].to_vec())),
            };
            if let Some((d, name)) = split {
                domain.get_or_insert(d);
                user = Some(name);
            }
        }
        let secret = match pass {
            None => CapturedSecret::None,
            Some(p) => match String::from_utf8(p) {
                Ok(password) => CapturedSecret::Plaintext { password },
                Err(e) => CapturedSecret::PlaintextBytes {
                    password: e.into_bytes(),
                },
            },
        };
        let credential = CapturedCredential {
            mechanism: x.mechanism.clone(),
            username: user.as_deref().map(lossy),
            domain: domain.as_deref().map(lossy),
            workstation: None,
            secret,
        };
        let decision = self.deps.auth.check(conn, "http", &credential).await;
        Self::note_verdict(out, i, x, credential, decision, user, domain);
    }

    /// One leg of a token exchange (NTLM, Negotiate) carried in a header.
    async fn extract_token(
        &self,
        parts: &RequestParts<'_>,
        conn: &ConnInfo,
        i: usize,
        x: &CompiledCredential,
        (mechanism, scheme, header, service): (&TokenMechanismSpec, &[u8], &[u8], &str),
        out: &mut Extracted,
    ) {
        let limits = &self.compiled().limits;
        let Some(value) = parts.header(header) else {
            return;
        };
        let Some(rest) = auth::strip_scheme(value, scheme) else {
            return;
        };
        let Some(token) = auth::decode_token(rest, limits.max_auth_token_bytes) else {
            Self::note_phase(out, i, AuthPhase::Failed, Some(AuthFailureSpec::Malformed));
            return;
        };
        let Some(factory) = self.deps.token_exchange.as_deref() else {
            tracing::debug!(extractor = %x.id, "token exchange requested but no factory is configured");
            Self::note_phase(
                out,
                i,
                AuthPhase::Failed,
                Some(AuthFailureSpec::Unsupported),
            );
            return;
        };
        let mech = match mechanism {
            TokenMechanismSpec::Ntlm => Mechanism::Ntlm,
            TokenMechanismSpec::Spnego => Mechanism::Spnego,
        };
        match self
            .exchanges
            .step(factory, &mech, service, conn, i, &token)
        {
            TokenStep::Continue(t) => {
                out.summary.challenge.get_or_insert(t);
                Self::note_phase(out, i, AuthPhase::Challenge, None);
            }
            TokenStep::Complete {
                output,
                credential,
                decision,
                ..
            } => {
                if let Some(t) = output {
                    out.summary.challenge.get_or_insert(t);
                }
                let user = credential.username.as_ref().map(|u| u.as_bytes().to_vec());
                let domain = credential.domain.as_ref().map(|d| d.as_bytes().to_vec());
                Self::note_verdict(out, i, x, credential, decision, user, domain);
            }
            TokenStep::Failed { output, reason } => {
                tracing::debug!(extractor = %x.id, %reason, "token exchange failed");
                if let Some(t) = output {
                    out.summary.challenge.get_or_insert(t);
                }
                Self::note_phase(out, i, AuthPhase::Failed, Some(AuthFailureSpec::Malformed));
            }
        }
    }

    /// HTTP Digest: issues a nonce for the next challenge and verifies a response.
    async fn extract_digest(
        &self,
        parts: &RequestParts<'_>,
        conn: &ConnInfo,
        i: usize,
        x: &CompiledCredential,
        now: u64,
        out: &mut Extracted,
    ) {
        let Some(CompiledScheme::Digest {
            scheme,
            header,
            algorithms,
            nonce,
            service,
            qop: accepted_qop,
            nonce_count,
            ..
        }) = &x.scheme
        else {
            return;
        };
        let limits = &self.compiled().limits;
        let realm = self.realms.get(i).map(Vec::as_slice).unwrap_or_default();
        out.summary
            .challenge
            .get_or_insert_with(|| auth::issue_nonce(self.nonce_key(), &x.id, realm, now, nonce));
        let Some(value) = parts.header(header) else {
            return;
        };
        let Some(rest) = auth::strip_scheme(value, scheme) else {
            return;
        };
        let fail = |out: &mut Extracted, why: AuthFailureSpec| {
            Self::note_phase(out, i, AuthPhase::Failed, Some(why));
        };
        if rest.len() > limits.max_auth_token_bytes {
            return fail(out, AuthFailureSpec::Malformed);
        }
        let Some(p) = auth::parse_digest(rest) else {
            return fail(out, AuthFailureSpec::Malformed);
        };
        let (Some(user), Some(response), Some(client_nonce), Some(uri)) = (
            p.username.as_deref(),
            p.response.as_deref(),
            p.nonce.as_deref(),
            p.uri.as_deref(),
        ) else {
            return fail(out, AuthFailureSpec::Malformed);
        };
        let Some(alg) = auth::digest_algorithm(p.algorithm.as_deref()) else {
            return fail(out, AuthFailureSpec::Unsupported);
        };
        let Ok(qop) = auth::digest_qop(p.qop.as_deref()) else {
            return fail(out, AuthFailureSpec::Unsupported);
        };
        let hashed_user = p
            .userhash
            .as_deref()
            .is_some_and(|u| u.eq_ignore_ascii_case(b"true"));
        if !algorithms.contains(&alg) || !accepted_qop.contains(&qop) || hashed_user {
            return fail(out, AuthFailureSpec::Unsupported);
        }
        // `auth-int` digests the whole entity body: only when the engine passed all of it.
        let body = match qop {
            DigestQopSpec::AuthInt => {
                let whole =
                    u64::try_from(parts.view.body.len()).is_ok_and(|n| n == parts.view.body_length);
                if !whole {
                    return fail(out, AuthFailureSpec::Unsupported);
                }
                Some(parts.view.body.as_ref())
            }
            DigestQopSpec::None | DigestQopSpec::Auth => None,
        };
        if p.realm.as_deref() != Some(realm) || uri != parts.view.target.as_ref() {
            return fail(out, AuthFailureSpec::Mismatch);
        }
        match auth::check_nonce(self.nonce_key(), &x.id, realm, now, nonce, client_nonce) {
            NonceCheck::Valid => {}
            NonceCheck::Stale => return fail(out, AuthFailureSpec::Stale),
            NonceCheck::Invalid => return fail(out, AuthFailureSpec::Mismatch),
        }
        // Nonce counts exist only with a `qop`; a count is used once presented.
        if nonce_count.is_some() && qop != DigestQopSpec::None {
            let Some(nc) = p.nc.as_deref().and_then(auth::parse_nc) else {
                return fail(out, AuthFailureSpec::Malformed);
            };
            if p.cnonce.is_none() {
                return fail(out, AuthFailureSpec::Malformed);
            }
            if let Some(table) = self.nonce_counts.get(i).and_then(Option::as_ref)
                && table.check(client_nonce, nc) == NcCheck::Replayed
            {
                return fail(out, AuthFailureSpec::Replayed);
            }
        }
        let username = lossy(user);
        let method = parts.view.method.as_ref();
        let known = self.deps.auth.known_password(service, &username, None);
        let verified = known.as_ref().is_some_and(|pw| {
            auth::expected_response(alg, &p, method, pw.as_bytes(), body)
                .is_some_and(|e| auth::ct_eq(&e, &response.to_ascii_lowercase()))
        });
        let field = |v: &Option<Vec<u8>>| v.as_deref().unwrap_or_default().to_vec();
        let mut challenge = Vec::new();
        for (k, part) in [
            realm.to_vec(),
            client_nonce.to_vec(),
            field(&p.nc),
            field(&p.cnonce),
            field(&p.qop),
            method.to_vec(),
            uri.to_vec(),
        ]
        .into_iter()
        .enumerate()
        {
            if k > 0 {
                challenge.push(b':');
            }
            challenge.extend_from_slice(&part);
        }
        // `auth-int`: the entity-body hash completes what a cracker needs.
        if let Some(b) = body {
            challenge.push(b':');
            challenge.extend_from_slice(&auth::digest_body_hash(alg, b));
        }
        let credential = CapturedCredential {
            mechanism: x.mechanism.clone(),
            username: Some(username.clone()),
            domain: Some(lossy(realm)),
            workstation: None,
            secret: CapturedSecret::ChallengeResponse {
                scheme: auth::digest_scheme_name(alg).to_owned(),
                challenge,
                response: response.to_vec(),
                crackable: None,
            },
        };
        let decision = match known.filter(|_| verified) {
            // The engine verified the proof against the account's password; the policy
            // names the principal from the same account.
            Some(password) => {
                let proven = CapturedCredential {
                    mechanism: x.mechanism.clone(),
                    username: Some(username),
                    domain: None,
                    workstation: None,
                    secret: CapturedSecret::Plaintext { password },
                };
                self.deps.auth.check(conn, service, &proven).await
            }
            None => AuthDecision::Reject,
        };
        Self::note_verdict(
            out,
            i,
            x,
            credential,
            decision,
            Some(user.to_vec()),
            Some(realm.to_vec()),
        );
    }

    fn route_when(&self, r: &CompiledRoute, input: &EvalInput<'_>) -> bool {
        r.when.as_ref().is_none_or(|w| w.eval(input))
    }

    /// Whether a per-connection `exact_rendered` route's target, rendered for the
    /// connection's local address, is the request's.
    fn rendered_matches(&self, r: &CompiledRoute, input: &EvalInput<'_>) -> bool {
        let RouteKey::ExactRendered { method, target, .. } = &r.key else {
            return false;
        };
        if method.as_slice() != input.req.view.method.as_ref() {
            return false;
        }
        let ids = ScopeIds {
            decoy: self.decoy_id.clone(),
            profile: self.bundle.id().to_owned(),
            ..ScopeIds::default()
        };
        let mut rctx = RenderCtx::new(self.render_env(), &ids);
        rctx.conn = Some(input.conn);
        rctx.req = Some(input.req);
        rctx.render(target)
            .is_ok_and(|t| t == input.req.view.target.as_ref())
    }

    /// Route selection; for a profile with `head_as_get`, a `HEAD` request that no route
    /// answers is selected again as the `GET` of the same target.
    fn select(&self, input: &EvalInput<'_>) -> Selection {
        let raw = self.select_as_spelled(input);
        if matches!(
            raw,
            Selection::Found {
                tier: MatchTier::Exact | MatchTier::Parametric,
                ..
            }
        ) {
            return raw;
        }
        // A spelling the reference treats as another one: the canonical request's route answers
        // it, before a class rule or the fallback over the spelled one. The answer is still
        // rendered for the request as it was sent.
        let target = canonical_target(&self.compiled().canonical, &input.req.view.target);
        let headers = self.canonical_headers(input.req.view);
        if target.is_none() && headers.is_none() {
            return raw;
        }
        let view = HttpRequestView {
            target: target.map_or_else(|| input.req.view.target.clone(), Bytes::from),
            headers: headers.unwrap_or_else(|| input.req.view.headers.clone()),
            ..input.req.view.clone()
        };
        let parts = self.parts(&view);
        match self.select_as_spelled(&EvalInput {
            req: &parts,
            ..*input
        }) {
            found @ Selection::Found {
                tier: MatchTier::Exact | MatchTier::Parametric | MatchTier::Class,
                ..
            } => found,
            _ => raw,
        }
    }

    /// The headers with a `Host` that is an IP address replaced by a name, when the profile
    /// says the reference serves it as one. `None` when there is nothing to replace.
    fn canonical_headers(&self, view: &HttpRequestView) -> Option<Vec<(Bytes, Bytes)>> {
        if !self.compiled().canonical.address_host
            || RequestShape::of(&view.headers).host() != HostForm::Address
        {
            return None;
        }
        // The name only has to look like one: nothing is rendered from it.
        let name = self
            .facts
            .get("canonical_host")
            .and_then(serde_json::Value::as_str)
            .map_or_else(
                || Bytes::from_static(b"localhost"),
                |n| Bytes::copy_from_slice(n.as_bytes()),
            );
        let mut headers = view.headers.clone();
        for (n, v) in &mut headers {
            if n.eq_ignore_ascii_case(b"host") {
                *v = name.clone();
            }
        }
        Some(headers)
    }

    fn select_as_spelled(&self, input: &EvalInput<'_>) -> Selection {
        let first = self.select_method(input);
        let as_get = self.compiled().head_as_get
            && matches!(first, Selection::NotFound { .. })
            && input.req.view.method.as_ref() == b"HEAD";
        if !as_get {
            return first;
        }
        let view = HttpRequestView {
            method: Bytes::from_static(b"GET"),
            ..input.req.view.clone()
        };
        let parts = self.parts(&view);
        match self.select_method(&EvalInput {
            req: &parts,
            ..*input
        }) {
            found @ Selection::Found { .. } => found,
            Selection::NotFound { .. } => first,
        }
    }

    fn select_method(&self, input: &EvalInput<'_>) -> Selection {
        let c = self.compiled();
        let max_near = c.limits.max_near_misses;
        let mut near: Vec<String> = Vec::new();
        let push_near = |near: &mut Vec<String>, id: &str| {
            if near.len() < max_near {
                near.push(id.to_owned());
            }
        };
        let mut first_layer: Option<usize> = None;
        let mut unvalidated: Option<usize> = None;
        // The first route that would have answered had the request been of a captured form.
        let mut uncaptured: Option<usize> = None;
        let shape = RequestShape::of(&input.req.view.headers);
        let version = input.req.view.version.clone();
        // An HTTP/2 request also takes the forms captured for HTTP/1.1 on a connection that
        // is kept (FORMAT.md §4.4).
        let keep_alive = input
            .req
            .view
            .is_http2()
            .then(|| shape.as_keep_alive(input.req.view.body_length));
        let mut of_form = |ri: usize, r: &CompiledRoute| {
            let held = r.forms.is_empty()
                || r.forms.iter().any(|f| {
                    f.holds(&version, &shape)
                        || keep_alive
                            .as_ref()
                            .is_some_and(|s| s.iter().any(|s| f.holds(b"HTTP/1.1", s)))
                });
            if !held {
                uncaptured.get_or_insert(ri);
            }
            held
        };
        let method = input.req.view.method.to_vec();
        let target = input.req.view.target.to_vec();
        for (li, layer) in c.layers.iter().enumerate() {
            if let Some(cond) = &layer.answers_when
                && !cond.eval(input)
            {
                continue;
            }
            first_layer.get_or_insert(li);
            if let Some(cands) = self.exact.get(&(li, method.clone(), target.clone())) {
                for &ri in cands {
                    let r = &c.routes[ri];
                    if self.route_when(r, input) && of_form(ri, r) {
                        return Selection::Found {
                            route: ri,
                            tier: MatchTier::Exact,
                            source: ResponseSource::Exact,
                            params: Vec::new(),
                        };
                    }
                    push_near(&mut near, &r.id);
                }
            }
            for &ri in self.rendered.get(li).map(Vec::as_slice).unwrap_or(&[]) {
                let r = &c.routes[ri];
                if !self.rendered_matches(r, input) {
                    continue;
                }
                if self.route_when(r, input) && of_form(ri, r) {
                    return Selection::Found {
                        route: ri,
                        tier: MatchTier::Exact,
                        source: ResponseSource::Exact,
                        params: Vec::new(),
                    };
                }
                push_near(&mut near, &r.id);
            }
            for &ri in self.parametric.get(li).map(Vec::as_slice).unwrap_or(&[]) {
                let r = &c.routes[ri];
                let RouteKey::Parametric {
                    method,
                    pattern,
                    query,
                } = &r.key
                else {
                    continue;
                };
                if method
                    .as_ref()
                    .is_some_and(|m| !m.matches(&input.req.view.method))
                {
                    continue;
                }
                if query
                    .as_ref()
                    .is_some_and(|q| !q.matches(input.req.query.unwrap_or(b"")))
                {
                    continue;
                }
                let Some(params) = pattern.matches(input.req.path) else {
                    continue;
                };
                let with = EvalInput {
                    params: &params,
                    ..*input
                };
                if self.route_when(r, &with) && of_form(ri, r) {
                    return Selection::Found {
                        route: ri,
                        tier: MatchTier::Parametric,
                        source: ResponseSource::Exact,
                        params,
                    };
                }
                push_near(&mut near, &r.id);
            }
            let mut layer_unvalidated = None;
            for &ri in self.class.get(li).map(Vec::as_slice).unwrap_or(&[]) {
                let r = &c.routes[ri];
                if !self.route_when(r, input) || !of_form(ri, r) {
                    continue;
                }
                match r.key {
                    RouteKey::Class { validated: true } => {
                        return Selection::Found {
                            route: ri,
                            tier: MatchTier::Class,
                            source: ResponseSource::Class,
                            params: Vec::new(),
                        };
                    }
                    _ => {
                        layer_unvalidated.get_or_insert(ri);
                    }
                }
            }
            if unvalidated.is_none() {
                unvalidated = layer_unvalidated;
            }
            if layer.next_on_no_match {
                continue;
            }
            return Selection::NotFound {
                reason: match (uncaptured, unvalidated) {
                    (Some(ri), _) => MissReason::UncapturedForm {
                        route: c.routes[ri].id.clone(),
                    },
                    (None, Some(ri)) => MissReason::UnvalidatedClass {
                        rule: c.routes[ri].id.clone(),
                    },
                    (None, None) => MissReason::NoRoute,
                },
                layer: Some(li),
                degraded: unvalidated
                    .or_else(|| {
                        first_layer
                            .and_then(|f| c.layers.get(f))
                            .and_then(|l| l.fallback)
                    })
                    .or(layer.fallback)
                    .or_else(|| self.miss_fallback(input.conn)),
                near,
            };
        }
        let reason = match (first_layer, uncaptured, unvalidated) {
            (None, _, _) => MissReason::NoLayer,
            (Some(_), Some(ri), _) => MissReason::UncapturedForm {
                route: c.routes[ri].id.clone(),
            },
            (Some(_), None, Some(ri)) => MissReason::UnvalidatedClass {
                rule: c.routes[ri].id.clone(),
            },
            (Some(_), None, None) => MissReason::NoRoute,
        };
        Selection::NotFound {
            reason,
            layer: first_layer,
            degraded: unvalidated
                .or_else(|| {
                    first_layer
                        .and_then(|f| c.layers.get(f))
                        .and_then(|l| l.fallback)
                })
                .or_else(|| self.miss_fallback(input.conn)),
            near,
        }
    }

    /// The profile's degraded answer to a miss on this connection.
    fn miss_fallback(&self, conn: &ConnInfo) -> Option<usize> {
        let c = self.compiled();
        c.miss_tls_fallback
            .filter(|_| conn.tls.is_some())
            .or(c.miss_fallback)
    }

    fn parts<'r>(&self, request: &'r HttpRequestView) -> RequestParts<'r> {
        let l = &self.compiled().limits;
        RequestParts::new(request, l.max_headers, l.max_inspect_body, l.max_fields)
    }

    /// Forgets the per-connection authentication state of a session (token exchanges in
    /// progress). Call it when the connection closes; exchanges are otherwise evicted
    /// oldest first past `limits.max_auth_exchanges`.
    pub fn end_session(&self, session_id: &str) {
        self.exchanges.end_session(session_id);
    }

    /// The answer to a request whose head is complete and whose body has not been read, when
    /// the route it selects answers before the body (`before_body`, FORMAT.md §7.7).
    ///
    /// `request` carries the head; its body and body length are ignored. Routes are selected
    /// as by [`Runtime::respond`], with conditions evaluated on an empty body and as if no
    /// credential was presented; credentials are extracted only once a route answers early.
    /// `None`: read the body, then call [`Runtime::respond`]. Never has side effects when it
    /// returns `None`.
    ///
    /// [`Runtime::check_head`] is the variant whose selection sees the credentials of the
    /// head (`Authorization`, token exchanges, Digest).
    pub async fn respond_before_body(
        &self,
        request: &HttpRequestView,
        ctx: &RequestContext<'_>,
    ) -> Option<EarlyAnswer> {
        self.respond_before_body_with_extras(request, ctx, &RequestExtras::default())
            .await
    }

    /// [`Runtime::respond_before_body`] with verdicts the engine reached itself
    /// ([`RequestExtras`], FORMAT.md §7.5).
    pub async fn respond_before_body_with_extras(
        &self,
        request: &HttpRequestView,
        ctx: &RequestContext<'_>,
        extras: &RequestExtras,
    ) -> Option<EarlyAnswer> {
        if !self.early {
            return None;
        }
        let c = self.compiled();
        let head = HttpRequestView {
            body: Bytes::new(),
            body_length: 0,
            ..request.clone()
        };
        let parts = self.parts(&head);
        let ids = self.scope_ids(Some(ctx.conn), ctx.actor);
        let now = unix_seconds(self.deps.env.as_ref());
        let loaded = self.load_flows(&ids, now).await.ok()?;
        let counts = self.count_requests(&ids, false).await.ok()?;
        let input = EvalInput {
            req: &parts,
            conn: ctx.conn,
            params: &[],
            flows: &loaded.inst,
            auth: &[],
            facts: &self.facts,
            counts,
        };
        let Selection::Found {
            route,
            tier,
            source,
            params,
        } = self.select(&input)
        else {
            return None;
        };
        let body = c.routes.get(route)?.before_body?;
        let mut extracted = Extracted::default();
        self.extract_credentials(
            &parts,
            ctx.conn,
            &loaded.inst,
            counts,
            now,
            ExtractPass::Rest,
            extras,
            &mut extracted,
        )
        .await;
        let plan = self
            .answer(
                route,
                tier,
                source,
                params,
                &parts,
                ctx,
                &ids,
                &loaded,
                &extracted,
                counts,
                now,
                &Prelude::default(),
            )
            .await
            .ok()?;
        if !c.count_scopes.is_empty()
            && let Err(e) = self.count_requests(&ids, true).await
        {
            tracing::warn!(error = %e, "request not counted");
        }
        Some(EarlyAnswer { plan, body })
    }

    /// First half of [`Runtime::respond`], for a request whose head is complete and whose body
    /// has not been read: counts the request, evaluates the credential extractors that read
    /// only the head (stepping token exchanges, issuing Digest nonces) and answers now when
    /// the route this selects answers before the body (`before_body`). Otherwise read the
    /// body (as [`EarlyAnswer::body`] would say for an early answer) and pass the returned
    /// [`HeadCheck`] to [`Runtime::respond_after_head`], which does not count the request or
    /// step a token exchange again.
    ///
    /// Interim responses of the selected route marked `before: body` (`100 Continue`) are
    /// in [`HeadCheck::interim`]: write them before reading the body.
    pub async fn check_head(
        &self,
        request: &HttpRequestView,
        ctx: &RequestContext<'_>,
    ) -> HeadOutcome {
        self.check_head_with_extras(request, ctx, &RequestExtras::default())
            .await
    }

    /// [`Runtime::check_head`] with verdicts the engine reached itself ([`RequestExtras`]).
    /// An `external` extractor without a verdict here waits for the one given to
    /// [`Runtime::respond_after_head_with_extras`]; a verdict is taken once per request.
    pub async fn check_head_with_extras(
        &self,
        request: &HttpRequestView,
        ctx: &RequestContext<'_>,
        extras: &RequestExtras,
    ) -> HeadOutcome {
        let none = || {
            HeadOutcome::Continue(HeadCheck {
                extracted: Extracted::default(),
                counts: None,
                interim: Vec::new(),
                prelude: Prelude::default(),
            })
        };
        if !self.early && !self.head_interim {
            return none();
        }
        let c = self.compiled();
        let head = HttpRequestView {
            body: Bytes::new(),
            body_length: 0,
            ..request.clone()
        };
        let parts = self.parts(&head);
        let ids = self.scope_ids(Some(ctx.conn), ctx.actor);
        let now = unix_seconds(self.deps.env.as_ref());
        let Ok(loaded) = self.load_flows(&ids, now).await else {
            return none();
        };
        let Ok(counts) = self.count_requests(&ids, true).await else {
            return none();
        };
        let mut extracted = Extracted::default();
        self.extract_credentials(
            &parts,
            ctx.conn,
            &loaded.inst,
            counts,
            now,
            ExtractPass::Head,
            extras,
            &mut extracted,
        )
        .await;
        let selection = {
            let input = EvalInput {
                req: &parts,
                conn: ctx.conn,
                params: &[],
                flows: &loaded.inst,
                auth: &extracted.records,
                facts: &self.facts,
                counts,
            };
            self.select(&input)
        };
        let mut prelude = Prelude {
            head_interim_done: true,
            carry: RenderCarry::default(),
        };
        let mut interim = Vec::new();
        if let Selection::Found {
            route,
            tier,
            source,
            params,
        } = selection
        {
            if let Some(body) = c.routes.get(route).and_then(|r| r.before_body)
                && let Ok(plan) = self
                    .answer(
                        route,
                        tier,
                        source,
                        params.clone(),
                        &parts,
                        ctx,
                        &ids,
                        &loaded,
                        &extracted,
                        counts,
                        now,
                        &Prelude::default(),
                    )
                    .await
            {
                return HeadOutcome::Answer(EarlyAnswer { plan, body });
            }
            if self.head_interim {
                let (i, carry) = self
                    .head_interim(
                        route, &params, &parts, ctx, &ids, &loaded, &extracted, counts,
                    )
                    .await;
                interim = i;
                prelude.carry = carry;
            }
        }
        HeadOutcome::Continue(HeadCheck {
            extracted,
            counts: Some(counts),
            interim,
            prelude,
        })
    }

    /// Second half of [`Runtime::respond`] after [`Runtime::check_head`]: `request` now
    /// carries the body.
    pub async fn respond_after_head(
        &self,
        request: &HttpRequestView,
        ctx: &RequestContext<'_>,
        head: HeadCheck,
    ) -> Outcome {
        self.respond_after_head_with_extras(request, ctx, head, &RequestExtras::default())
            .await
    }

    /// [`Runtime::respond_after_head`] with verdicts the engine reached itself
    /// ([`RequestExtras`]).
    pub async fn respond_after_head_with_extras(
        &self,
        request: &HttpRequestView,
        ctx: &RequestContext<'_>,
        head: HeadCheck,
        extras: &RequestExtras,
    ) -> Outcome {
        self.respond_with(
            request,
            ctx,
            head.extracted,
            head.counts,
            &head.prelude,
            extras,
        )
        .await
    }

    /// Answers one request.
    ///
    /// Never fails: problems (state store, rendering, handlers) become a [`Miss`] with a
    /// reason, so the caller can relay to a twin or queue a lab replay.
    ///
    /// Interim responses of the route come in [`ResponsePlan::interim`], those marked
    /// `before: body` included (use [`Runtime::check_head`] to send them before the body).
    pub async fn respond(&self, request: &HttpRequestView, ctx: &RequestContext<'_>) -> Outcome {
        self.respond_with_extras(request, ctx, &RequestExtras::default())
            .await
    }

    /// [`Runtime::respond`] with verdicts the engine reached itself ([`RequestExtras`],
    /// FORMAT.md §7.5): an extractor whose mechanism has a verdict takes it instead of
    /// reading the request and asking the auth policy.
    pub async fn respond_with_extras(
        &self,
        request: &HttpRequestView,
        ctx: &RequestContext<'_>,
        extras: &RequestExtras,
    ) -> Outcome {
        self.respond_with(
            request,
            ctx,
            Extracted::default(),
            None,
            &Prelude::default(),
            extras,
        )
        .await
    }

    async fn respond_with(
        &self,
        request: &HttpRequestView,
        ctx: &RequestContext<'_>,
        mut extracted: Extracted,
        counts: Option<RequestCounts>,
        pre: &Prelude,
        extras: &RequestExtras,
    ) -> Outcome {
        let c = self.compiled();
        let parts = self.parts(request);
        let ids = self.scope_ids(Some(ctx.conn), ctx.actor);
        let now = unix_seconds(self.deps.env.as_ref());
        let unavailable = |e: StateError, credentials: Vec<CredentialAttempt>| {
            Outcome::Miss(Miss {
                reason: state_failed(e),
                layer: None,
                degraded: None,
                near: Vec::new(),
                credentials,
            })
        };
        let loaded = match self.load_flows(&ids, now).await {
            Ok(f) => f,
            Err(e) => return unavailable(e, extracted.attempts),
        };
        let counts = match counts {
            Some(n) => n,
            None => match self.count_requests(&ids, true).await {
                Ok(n) => n,
                Err(e) => return unavailable(e, extracted.attempts),
            },
        };
        self.extract_credentials(
            &parts,
            ctx.conn,
            &loaded.inst,
            counts,
            now,
            ExtractPass::Rest,
            extras,
            &mut extracted,
        )
        .await;
        let selection = {
            let input = EvalInput {
                req: &parts,
                conn: ctx.conn,
                params: &[],
                flows: &loaded.inst,
                auth: &extracted.records,
                facts: &self.facts,
                counts,
            };
            self.select(&input)
        };
        match selection {
            Selection::Found {
                route,
                tier,
                source,
                params,
            } => {
                let ans = self
                    .answer(
                        route, tier, source, params, &parts, ctx, &ids, &loaded, &extracted,
                        counts, now, pre,
                    )
                    .await;
                match ans {
                    Ok(plan) => Outcome::Answer(plan),
                    Err(reason) => {
                        let layer = c.routes.get(route).map(|r| r.layer);
                        let fallback = layer
                            .and_then(|l| c.layers.get(l))
                            .and_then(|l| l.fallback)
                            .or_else(|| self.miss_fallback(ctx.conn))
                            .filter(|&f| f != route);
                        let degraded = match fallback {
                            Some(f) => self
                                .answer(
                                    f,
                                    MatchTier::Fallback,
                                    ResponseSource::Degraded,
                                    Vec::new(),
                                    &parts,
                                    ctx,
                                    &ids,
                                    &loaded,
                                    &extracted,
                                    counts,
                                    now,
                                    pre,
                                )
                                .await
                                .ok()
                                .map(Box::new),
                            None => None,
                        };
                        Outcome::Miss(Miss {
                            reason,
                            layer: layer.and_then(|l| c.layers.get(l)).map(|l| l.id.clone()),
                            degraded,
                            near: Vec::new(),
                            credentials: extracted.attempts.clone(),
                        })
                    }
                }
            }
            Selection::NotFound {
                reason,
                layer,
                degraded,
                near,
            } => {
                let degraded = match degraded {
                    Some(ri) => {
                        let tier = match c.routes.get(ri).map(|r| &r.key) {
                            Some(RouteKey::Class { .. }) => MatchTier::Class,
                            _ => MatchTier::Fallback,
                        };
                        self.answer(
                            ri,
                            tier,
                            ResponseSource::Degraded,
                            Vec::new(),
                            &parts,
                            ctx,
                            &ids,
                            &loaded,
                            &extracted,
                            counts,
                            now,
                            pre,
                        )
                        .await
                        .ok()
                        .map(Box::new)
                    }
                    None => None,
                };
                Outcome::Miss(Miss {
                    reason,
                    layer: layer.and_then(|l| c.layers.get(l)).map(|l| l.id.clone()),
                    degraded,
                    near,
                    credentials: extracted.attempts.clone(),
                })
            }
        }
    }

    /// Applies one flow event to `post`, unless its flow belongs to a disabled pack or was
    /// committed by an earlier attempt of this answer.
    #[allow(clippy::too_many_arguments)]
    fn transition(
        &self,
        fi: usize,
        ev: &str,
        ordinal: usize,
        proto: &EvalInput<'_>,
        committed: &[bool],
        post: &mut [FlowInstance],
        dirty: &mut [bool],
        changes: &mut Vec<(usize, Option<usize>, StateChange)>,
        rctx: &mut RenderCtx<'_>,
        now: u64,
    ) -> Result<(), RenderError> {
        let c = self.compiled();
        let Some(f) = c.flows.get(fi) else {
            return Ok(());
        };
        if !self.pack_on(f.pack) || committed.get(fi).copied().unwrap_or(false) {
            return Ok(());
        }
        let cur = post.get(fi).map(|i| i.state.clone()).unwrap_or_default();
        let chosen = {
            let input = EvalInput {
                flows: &*post,
                ..*proto
            };
            f.transitions.iter().find(|t| {
                t.on == ev
                    && (t.from.is_empty() || t.from.contains(&cur))
                    && t.guard.as_ref().is_none_or(|g| g.eval(&input))
            })
        };
        let Some(t) = chosen else {
            changes.push((
                ordinal,
                Some(fi),
                StateChange {
                    flow: f.id.clone(),
                    event: ev.to_owned(),
                    from: cur.clone(),
                    to: cur,
                    ignored: true,
                },
            ));
            return Ok(());
        };
        let mut sets = Vec::new();
        for a in &t.actions {
            if let CompiledAction::Set(var, tpl) = a {
                sets.push((var.clone(), rctx.render(tpl)?));
            }
        }
        let Some(inst) = post.get_mut(fi) else {
            return Ok(());
        };
        let mut sets = sets.into_iter();
        for a in &t.actions {
            match a {
                CompiledAction::Set(..) => {
                    if let Some((var, v)) = sets.next() {
                        inst.vars.insert(var, FlowValue::Text(v));
                    }
                }
                CompiledAction::Incr(var, by) => {
                    let cur = match inst.vars.get(var) {
                        Some(FlowValue::Int(n)) => *n,
                        _ => 0,
                    };
                    inst.vars
                        .insert(var.clone(), FlowValue::Int(cur.saturating_add(*by)));
                }
                CompiledAction::Reset(var) => {
                    if let Some(init) = f.vars.get(var) {
                        inst.vars.insert(var.clone(), init.clone());
                    }
                }
                CompiledAction::ResetAll => {
                    inst.vars = f.vars.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                }
            }
        }
        let to = t.to.clone().unwrap_or_else(|| cur.clone());
        if to != cur {
            inst.state = to.clone();
            inst.entered_at = now;
        }
        if let Some(d) = dirty.get_mut(fi) {
            *d = true;
        }
        changes.push((
            ordinal,
            Some(fi),
            StateChange {
                flow: f.id.clone(),
                event: ev.to_owned(),
                from: cur,
                to,
                ignored: false,
            },
        ));
        Ok(())
    }

    /// Calls a route's handler and resolves what it asked for: honeytokens are minted into
    /// its response; events, mutations, latency class and tags are returned.
    #[allow(clippy::too_many_arguments)]
    async fn call_handler(
        &self,
        route: &CompiledRoute,
        name: &str,
        config: &serde_json::Value,
        parts: &RequestParts<'_>,
        ctx: &RequestContext<'_>,
        ids: &ScopeIds,
        post: &[FlowInstance],
        params: &[(String, Vec<u8>)],
    ) -> Result<HandlerOutput, MissReason> {
        let c = self.compiled();
        let limits = &c.limits;
        let unavailable = || MissReason::HandlerUnavailable {
            route: route.id.clone(),
            handler: name.to_owned(),
        };
        let failed = |error: String| MissReason::HandlerFailed {
            route: route.id.clone(),
            handler: name.to_owned(),
            error,
        };
        let host = self.deps.handlers.as_ref().ok_or_else(unavailable)?;
        let module = self.bundle.handler_module(name).ok_or_else(unavailable)?;
        let flows_by_id: BTreeMap<String, FlowInstance> = c
            .flows
            .iter()
            .zip(post.iter())
            .filter(|(f, _)| self.pack_on(f.pack))
            .map(|(f, i)| (f.id.clone(), i.clone()))
            .collect();
        let mut state = HandlerState::default();
        let mut state_raw: [Option<serde_json::Value>; 2] = [None, None];
        for (k, scope) in [HandlerScope::Session, HandlerScope::Actor]
            .into_iter()
            .enumerate()
        {
            let key = ids.key(handler_value_scope(scope), format!("handler/{name}"));
            let raw = self.deps.store.get(&key).await.map_err(state_failed)?;
            let map = handler_map(raw.clone());
            match scope {
                HandlerScope::Session => state.session = map,
                HandlerScope::Actor => state.actor = map,
            }
            if let Some(slot) = state_raw.get_mut(k) {
                *slot = raw;
            }
        }
        let answer = host
            .call_with_effects(HandlerCall {
                profile: self.bundle.id(),
                handler: name,
                module_sha256: &module.sha256,
                module: &module.bytes,
                route: &route.id,
                request: parts.view,
                conn: ctx.conn,
                facts: &self.facts,
                flows: &flows_by_id,
                params,
                config,
                state: &state,
            })
            .await
            .map_err(|e| failed(e.0))?;
        let HandlerAnswer {
            response: resp,
            effects,
        } = answer;
        let max = limits.max_handler_effects;
        let mut message = resp.status_line.map(|sl| {
            PlannedMessage::Http(HttpMessage {
                status_code: parse_status_code(&sl),
                status_line: sl,
                headers: resp.headers,
                line_ending: resp.line_ending,
                body: resp.body,
                framing: resp.framing,
            })
        });
        let pack = route
            .pack
            .and_then(|p| c.packs.get(p))
            .map(|p| p.spec.id.as_str());
        let mut emissions = Vec::new();
        for tok in effects.honeytokens.iter().take(max) {
            match tok {
                HandlerToken::Mint { kind, placeholder } => {
                    if placeholder.is_empty() {
                        return Err(failed("empty honeytoken placeholder".to_owned()));
                    }
                    let token = format!("handler:{name}:{}", hex::encode(placeholder));
                    let value = self
                        .deps
                        .honeytokens
                        .as_deref()
                        .and_then(|s| {
                            s.resolve(&HoneytokenRequest {
                                decoy: &self.decoy_id,
                                profile: self.bundle.id(),
                                pack,
                                token: &token,
                                kind,
                                session: Some(&ctx.conn.session_id),
                            })
                        })
                        .ok_or_else(|| failed(format!("no honeytoken of kind `{kind}`")))?;
                    if let Some(m) = &mut message {
                        substitute(m, placeholder, value.as_bytes(), limits.max_render_bytes)
                            .map_err(failed)?;
                    }
                    emissions.push(HoneytokenEmission {
                        token,
                        kind: kind.clone(),
                        pack: pack.map(str::to_owned),
                        value: None,
                    });
                }
                HandlerToken::Register { kind, value } => {
                    let digest: String = sha256_hex(value).chars().take(16).collect();
                    emissions.push(HoneytokenEmission {
                        token: format!("handler:{name}:{digest}"),
                        kind: kind.clone(),
                        pack: pack.map(str::to_owned),
                        value: Some(lossy(value)),
                    });
                }
            }
        }
        if effects.honeytokens.len() > max
            || effects.events.len() > max
            || effects.mutations.len() > max
            || effects.tags.len() > max
        {
            tracing::debug!(handler = name, max, "handler effects truncated");
        }
        let latency = effects.latency_class.as_deref().and_then(|n| {
            let found = c.latency_names.iter().position(|x| x == n);
            if found.is_none() {
                tracing::debug!(handler = name, class = n, "unknown latency class ignored");
            }
            found
        });
        Ok(HandlerOutput {
            message,
            connection: resp.connection,
            events: effects
                .events
                .iter()
                .take(max)
                .map(|e| (e.flow.clone(), e.event.clone()))
                .collect(),
            emissions,
            mutations: effects.mutations.into_iter().take(max).collect(),
            latency,
            tags: effects.tags.into_iter().take(max).collect(),
            state,
            state_raw,
        })
    }

    /// Saves a handler's mutations (compare-and-swap per scope, bounded retries). Mutations
    /// that would take a scope past `max_handler_state_keys` or `max_handler_state_bytes`
    /// are skipped. Failures are logged: the answer is already decided.
    async fn commit_handler_state(&self, ids: &ScopeIds, name: &str, h: &HandlerOutput) {
        let limits = &self.compiled().limits;
        for (k, scope) in [HandlerScope::Session, HandlerScope::Actor]
            .into_iter()
            .enumerate()
        {
            let muts: Vec<&HandlerMutation> =
                h.mutations.iter().filter(|m| m.scope == scope).collect();
            if muts.is_empty() {
                continue;
            }
            let vs = handler_value_scope(scope);
            let key = ids.key(vs, format!("handler/{name}"));
            let ttl = self.ttls.for_scope(vs);
            let mut raw = h.state_raw.get(k).cloned().flatten();
            let mut map = match scope {
                HandlerScope::Session => h.state.session.clone(),
                HandlerScope::Actor => h.state.actor.clone(),
            };
            let mut saved = false;
            for _ in 0..=limits.max_state_retries {
                let next = apply_bounded(
                    map.clone(),
                    &muts,
                    limits.max_handler_state_keys,
                    limits.max_handler_state_bytes,
                );
                let Ok(value) = serde_json::to_value(&next) else {
                    break;
                };
                match self
                    .deps
                    .store
                    .compare_and_swap(&key, raw.as_ref(), value, ttl)
                    .await
                {
                    Ok(true) => {
                        saved = true;
                        break;
                    }
                    Ok(false) => match self.deps.store.get(&key).await {
                        Ok(r) => {
                            map = handler_map(r.clone());
                            raw = r;
                        }
                        Err(e) => {
                            tracing::warn!(handler = name, error = %e, "handler state unavailable");
                            break;
                        }
                    },
                    Err(e) => {
                        tracing::warn!(handler = name, error = %e, "handler state unavailable");
                        break;
                    }
                }
            }
            if !saved {
                tracing::warn!(handler = name, ?scope, "handler state not saved");
            }
        }
    }

    /// Applies the wraps of the layers in front of `layer` to an HTTP answer, nearest first.
    async fn apply_wraps(
        &self,
        layer: usize,
        message: &mut Option<PlannedMessage>,
        rctx: &mut RenderCtx<'_>,
        input: &EvalInput<'_>,
    ) -> Result<(), RenderError> {
        let Some(PlannedMessage::Http(m)) = message else {
            return Ok(());
        };
        let c = self.compiled();
        for li in (0..layer).rev() {
            let Some(l) = c.layers.get(li) else {
                continue;
            };
            for w in &l.wraps {
                if let Some(r) = &w.status
                    && !m.status_code.is_some_and(|s| r.contains(i64::from(s)))
                {
                    continue;
                }
                if w.when.as_ref().is_some_and(|cnd| !cnd.eval(input)) {
                    continue;
                }
                rctx.prefetch(self.deps.store.as_ref(), &self.ttls, &w.stateful_vars)
                    .await?;
                if !w.remove.is_empty() {
                    m.headers.retain(|h| {
                        header_name(h)
                            .is_none_or(|n| !w.remove.iter().any(|r| n.eq_ignore_ascii_case(r)))
                    });
                }
                for t in &w.set {
                    let h = Self::render_header(t, rctx)?;
                    let Some(name) = header_name(&h).map(<[u8]>::to_vec) else {
                        m.headers.push(h);
                        continue;
                    };
                    let same = |x: &PlannedHeader| {
                        header_name(x).is_some_and(|n| n.eq_ignore_ascii_case(&name))
                    };
                    match m.headers.iter().position(same) {
                        Some(at) => {
                            if let Some(slot) = m.headers.get_mut(at) {
                                *slot = h;
                            }
                            let mut i = 0usize;
                            m.headers.retain(|x| {
                                let keep = i <= at || !same(x);
                                i += 1;
                                keep
                            });
                        }
                        None => m.headers.push(h),
                    }
                }
                for (k, t) in w.prepend.iter().enumerate() {
                    let h = Self::render_header(t, rctx)?;
                    m.headers.insert(k.min(m.headers.len()), h);
                }
                for t in &w.append {
                    let h = Self::render_header(t, rctx)?;
                    m.headers.push(h);
                }
            }
        }
        Ok(())
    }

    /// Builds the answer of a selected route. Flow updates are committed with
    /// compare-and-swap: on a conflict the flows not committed yet are reloaded and the
    /// answer is evaluated again (`limits.max_state_retries` times at most), keeping the
    /// stateful values and honeytokens already drawn and the handler's answer.
    #[allow(clippy::too_many_arguments)]
    async fn answer(
        &self,
        ri: usize,
        tier: MatchTier,
        source: ResponseSource,
        params: Vec<(String, Vec<u8>)>,
        parts: &RequestParts<'_>,
        ctx: &RequestContext<'_>,
        ids: &ScopeIds,
        loaded: &LoadedFlows,
        extracted: &Extracted,
        counts: RequestCounts,
        now: u64,
        pre: &Prelude,
    ) -> Result<ResponsePlan, MissReason> {
        let c = self.compiled();
        let route = c.routes.get(ri).ok_or(MissReason::NoRoute)?;
        let render_failed = |e: RenderError| MissReason::RenderFailed {
            route: route.id.clone(),
            error: e.to_string(),
        };
        let nflows = c.flows.len();
        let mut base = loaded.clone();
        let mut committed = vec![false; nflows];
        let mut kept: Vec<(usize, Option<usize>, StateChange)> = Vec::new();
        let mut carry = pre.carry.clone();
        let mut handler: Option<HandlerOutput> = None;
        let attempts = c.limits.max_state_retries.saturating_add(1);
        let mut attempt = 0u32;
        let (mut message, connection, mut changes, mut emissions, interim) = loop {
            attempt = attempt.saturating_add(1);
            let mut post: Vec<FlowInstance> = base.inst.clone();
            let mut dirty = vec![false; nflows];
            let mut changes: Vec<(usize, Option<usize>, StateChange)> = Vec::new();
            let proto = EvalInput {
                req: parts,
                conn: ctx.conn,
                params: &params,
                flows: &[],
                auth: &extracted.records,
                facts: &self.facts,
                counts,
            };
            let mut rctx = RenderCtx::new(self.render_env(), ids);
            rctx.restore(std::mem::take(&mut carry));
            rctx.req = Some(parts);
            rctx.conn = Some(ctx.conn);
            rctx.params = &params;
            rctx.flows = &base.inst;
            rctx.auth = Some(&extracted.summary);
            rctx.counts = counts;
            rctx.prefetch(self.deps.store.as_ref(), &self.ttls, &route.stateful_vars)
                .await
                .map_err(render_failed)?;

            // Interim responses, seeing the flows as the request found them.
            let mut interim: Vec<(HttpMessage, Option<usize>)> = Vec::new();
            {
                let input = EvalInput {
                    flows: &base.inst,
                    ..proto
                };
                for ci in &route.interim {
                    if ci.phase == InterimPhaseSpec::Body && pre.head_interim_done {
                        continue;
                    }
                    if !ci.when.as_ref().is_none_or(|w| w.eval(&input)) {
                        continue;
                    }
                    let m = Self::render_interim(ci, &mut rctx).map_err(render_failed)?;
                    interim.push((m, ci.latency));
                }
            }

            // Flow transitions: the route's events, then the handler's.
            let mut ordinal = 0usize;
            for (fi, ev) in &route.events {
                self.transition(
                    *fi,
                    ev,
                    ordinal,
                    &proto,
                    &committed,
                    &mut post,
                    &mut dirty,
                    &mut changes,
                    &mut rctx,
                    now,
                )
                .map_err(render_failed)?;
                ordinal = ordinal.saturating_add(1);
            }
            if let CompiledResponse::Handler { name, config } = &route.response
                && handler.is_none()
            {
                let out = self
                    .call_handler(route, name, config, parts, ctx, ids, &post, &params)
                    .await?;
                handler = Some(out);
            }
            if let Some(h) = &handler {
                for (flow, ev) in &h.events {
                    match c.flows.iter().position(|f| &f.id == flow) {
                        Some(fi) => self
                            .transition(
                                fi,
                                ev,
                                ordinal,
                                &proto,
                                &committed,
                                &mut post,
                                &mut dirty,
                                &mut changes,
                                &mut rctx,
                                now,
                            )
                            .map_err(render_failed)?,
                        None => changes.push((
                            ordinal,
                            None,
                            StateChange {
                                flow: flow.clone(),
                                event: ev.clone(),
                                from: String::new(),
                                to: String::new(),
                                ignored: true,
                            },
                        )),
                    }
                    ordinal = ordinal.saturating_add(1);
                }
            }
            rctx.flows = &post;

            // Message.
            let (mut message, connection) = match &route.response {
                CompiledResponse::Silent => (None, route.connection),
                CompiledResponse::Raw(body) => (
                    Some(PlannedMessage::Raw(
                        self.render_body(body, &mut rctx).map_err(render_failed)?,
                    )),
                    route.connection,
                ),
                CompiledResponse::Http(h) => (
                    Some(PlannedMessage::Http(
                        self.render_http(h, &mut rctx).map_err(render_failed)?,
                    )),
                    route.connection,
                ),
                CompiledResponse::Handler { .. } => match &handler {
                    Some(h) => (h.message.clone(), h.connection),
                    None => (None, route.connection),
                },
            };
            let input = EvalInput {
                flows: &post,
                ..proto
            };
            self.apply_wraps(route.layer, &mut message, &mut rctx, &input)
                .await
                .map_err(render_failed)?;

            // Commit state.
            let mut newly: Vec<(usize, serde_json::Value)> = Vec::new();
            let mut conflict = false;
            for (fi, f) in c.flows.iter().enumerate() {
                if !dirty.get(fi).copied().unwrap_or(false)
                    || committed.get(fi).copied().unwrap_or(false)
                {
                    continue;
                }
                let Some(inst) = post.get(fi) else { continue };
                let value = serde_json::to_value(inst).map_err(state_failed)?;
                let expected = base.raw.get(fi).and_then(Option::as_ref);
                let swapped = self
                    .deps
                    .store
                    .compare_and_swap(
                        &self.flow_key(ids, f),
                        expected,
                        value.clone(),
                        self.flow_ttl(f),
                    )
                    .await
                    .map_err(state_failed)?;
                if swapped {
                    newly.push((fi, value));
                } else {
                    conflict = true;
                }
            }
            if !conflict {
                let emissions = rctx.emissions();
                break (message, connection, changes, emissions, interim);
            }
            carry = rctx.take_carry();
            for (fi, value) in newly {
                if let Some(slot) = committed.get_mut(fi) {
                    *slot = true;
                }
                kept.extend(changes.iter().filter(|(_, f, _)| *f == Some(fi)).cloned());
                if let (Some(b), Some(p)) = (base.inst.get_mut(fi), post.get(fi)) {
                    *b = p.clone();
                }
                if let Some(r) = base.raw.get_mut(fi) {
                    *r = Some(value);
                }
            }
            if attempt >= attempts {
                return Err(MissReason::StateUnavailable {
                    error: format!("flow state contention after {attempt} attempts"),
                });
            }
            for (fi, f) in c.flows.iter().enumerate() {
                if committed.get(fi).copied().unwrap_or(false) {
                    continue;
                }
                let (inst, raw) = self.load_flow(ids, f, now).await.map_err(state_failed)?;
                if let Some(b) = base.inst.get_mut(fi) {
                    *b = inst;
                }
                if let Some(r) = base.raw.get_mut(fi) {
                    *r = raw;
                }
            }
        };
        changes.extend(kept);
        changes.sort_by_key(|(ordinal, _, _)| *ordinal);

        let mut handler_name = None;
        let mut tags = Vec::new();
        let mut latency_class = None;
        if let (CompiledResponse::Handler { name, .. }, Some(h)) = (&route.response, &handler) {
            self.commit_handler_state(ids, name, h).await;
            emissions.extend(h.emissions.iter().cloned());
            tags = h.tags.clone();
            latency_class = h.latency;
            handler_name = Some(name.clone());
        }

        let env = self.deps.env.as_ref();
        let interim = interim
            .into_iter()
            .map(|(message, latency)| InterimResponse {
                delay: latency
                    .and_then(|i| c.latency.get(i))
                    .map_or(Duration::ZERO, |d| d.sample(env)),
                message,
            })
            .collect();
        // A `HEAD` is never answered with a body, whatever the route, handler or fallback
        // that answers it says.
        if parts.view.method.as_ref() == b"HEAD" {
            message = message.map(head_only);
        }
        let dist = latency_class
            .or(route.latency)
            .or(c.default_latency)
            .and_then(|i| c.latency.get(i));
        let delay = dist.map_or(Duration::ZERO, |d| d.sample(env));
        let chunks = match &message {
            Some(PlannedMessage::Http(m)) => match &m.framing {
                Framing::Chunked(cp) => chunk_count(cp, m.body.len()),
                _ => 0,
            },
            _ => 0,
        };
        let timing = dist.and_then(|d| d.sample_timing(env, delay, chunks));

        let pack = route.pack.and_then(|p| c.packs.get(p));
        let handoff = match pack {
            Some(p) if route.handoff || route.stage == Some(StageSpec::Outcome) => {
                p.spec.handoff.as_ref().map(|h| HandoffDescriptor {
                    pack: p.spec.id.clone(),
                    kind: h.kind,
                    target: h.target.clone(),
                    params: h.params.clone(),
                })
            }
            _ => None,
        };
        let annotations = Annotations {
            profile: self.bundle.id().to_owned(),
            route_id: route.id.clone(),
            source,
            tier,
            layer: c
                .layers
                .get(route.layer)
                .map(|l| l.id.clone())
                .unwrap_or_default(),
            params: params.iter().map(|(k, v)| (k.clone(), lossy(v))).collect(),
            vuln: pack.map(|p| VulnAnnotation {
                pack: p.spec.id.clone(),
                stage: route.stage,
                cves: p.spec.cves.clone(),
                outcome: p.spec.outcome.kind,
            }),
            signature: route
                .signature
                .clone()
                .or_else(|| pack.map(|p| p.spec.signature.id.clone())),
            handoff,
            honeytokens: emissions,
            state_changes: changes.into_iter().map(|(_, _, ch)| ch).collect(),
            credentials: extracted.attempts.clone(),
            handler: handler_name,
            evidence: route.evidence.clone(),
            timing,
            tags,
        };
        Ok(ResponsePlan {
            message,
            connection,
            delay,
            annotations,
            interim,
        })
    }

    /// Renders an interim response (status line and headers, no body).
    fn render_interim(
        ci: &CompiledInterim,
        rctx: &mut RenderCtx<'_>,
    ) -> Result<HttpMessage, RenderError> {
        let status_line = Bytes::from(rctx.render(&ci.status)?);
        if !crate::compile::is_interim_status(&status_line) {
            return Err(RenderError::Interim(format!(
                "status line `{}` is not 1xx (101 excluded)",
                lossy(&status_line)
            )));
        }
        let headers = ci
            .headers
            .iter()
            .map(|x| Self::render_header(x, rctx))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(HttpMessage {
            status_code: parse_status_code(&status_line),
            status_line,
            headers,
            line_ending: ci.line_ending,
            body: Bytes::new(),
            framing: Framing::NoBody,
        })
    }

    /// The `before: body` interim responses of route `ri` for a head, and the stateful values
    /// they drew. One that fails to render is skipped.
    #[allow(clippy::too_many_arguments)]
    async fn head_interim(
        &self,
        ri: usize,
        params: &[(String, Vec<u8>)],
        parts: &RequestParts<'_>,
        ctx: &RequestContext<'_>,
        ids: &ScopeIds,
        loaded: &LoadedFlows,
        extracted: &Extracted,
        counts: RequestCounts,
    ) -> (Vec<InterimResponse>, RenderCarry) {
        let c = self.compiled();
        let Some(route) = c.routes.get(ri) else {
            return (Vec::new(), RenderCarry::default());
        };
        let input = EvalInput {
            req: parts,
            conn: ctx.conn,
            params,
            flows: &loaded.inst,
            auth: &extracted.records,
            facts: &self.facts,
            counts,
        };
        let mut rctx = RenderCtx::new(self.render_env(), ids);
        rctx.req = Some(parts);
        rctx.conn = Some(ctx.conn);
        rctx.params = params;
        rctx.flows = &loaded.inst;
        rctx.auth = Some(&extracted.summary);
        rctx.counts = counts;
        let env = self.deps.env.as_ref();
        let mut out = Vec::new();
        for ci in route
            .interim
            .iter()
            .filter(|i| i.phase == InterimPhaseSpec::Body)
        {
            if !ci.when.as_ref().is_none_or(|w| w.eval(&input)) {
                continue;
            }
            if let Err(e) = rctx
                .prefetch(self.deps.store.as_ref(), &self.ttls, &ci.stateful_vars)
                .await
            {
                tracing::warn!(route = %route.id, error = %e, "interim response not rendered");
                continue;
            }
            match Self::render_interim(ci, &mut rctx) {
                Ok(message) => out.push(InterimResponse {
                    delay: ci
                        .latency
                        .and_then(|i| c.latency.get(i))
                        .map_or(Duration::ZERO, |d| d.sample(env)),
                    message,
                }),
                Err(e) => {
                    tracing::warn!(route = %route.id, error = %e, "interim response not rendered");
                }
            }
        }
        (out, rctx.take_carry())
    }

    /// `render`'s value, from the render cache when it is there.
    fn cached(
        &self,
        key: CacheKey,
        render: impl FnOnce() -> Result<Bytes, RenderError>,
    ) -> Result<Bytes, RenderError> {
        if let Some(b) = self.cache.lock().get(&key) {
            return Ok(b.clone());
        }
        let b = render()?;
        self.cache.lock().insert(key, b.clone());
        Ok(b)
    }

    fn seeded_fixed(&self, pack: usize, index: usize) -> bool {
        self.seeded_cacheable
            .get(pack)
            .and_then(|p| p.get(index))
            .copied()
            .unwrap_or(false)
    }

    fn render_body(
        &self,
        b: &CompiledBody,
        rctx: &mut RenderCtx<'_>,
    ) -> Result<Bytes, RenderError> {
        let c = self.compiled();
        let max = c.limits.max_render_bytes;
        match b {
            CompiledBody::Empty => Ok(Bytes::new()),
            CompiledBody::Static(b) => Ok(b.clone()),
            CompiledBody::Template(t) => rctx.render(t).map(Bytes::from),
            CompiledBody::Spliced { base, splices } => {
                let mut out = Vec::with_capacity(base.len());
                let mut pos = 0usize;
                for (at, len, t) in splices {
                    out.extend_from_slice(base.get(pos..*at).unwrap_or_default());
                    rctx.render_into(t, &mut out)?;
                    pos = at.saturating_add(*len);
                    if out.len() > max {
                        return Err(RenderError::TooLarge(max));
                    }
                }
                out.extend_from_slice(base.get(pos..).unwrap_or_default());
                Ok(Bytes::from(out))
            }
            CompiledBody::Seeded { pack, index } => {
                let s = c
                    .packs
                    .get(*pack)
                    .and_then(|p| p.seeded.get(*index))
                    .ok_or_else(|| RenderError::UnknownTemplate(format!("seeded #{index}")))?;
                if self.seeded_fixed(*pack, *index) {
                    return self.cached(CacheKey::Seeded(*pack, *index), || {
                        self.render_body(&s.body, rctx)
                    });
                }
                self.render_body(&s.body, rctx)
            }
            CompiledBody::Sliced {
                inner,
                header,
                unit,
            } => {
                let whole = self.render_body(inner, rctx)?;
                let total = u64::try_from(whole.len()).unwrap_or(u64::MAX);
                let part = rctx
                    .req
                    .and_then(|r| {
                        r.view
                            .headers
                            .iter()
                            .find(|(n, _)| n.eq_ignore_ascii_case(header))
                    })
                    .and_then(|(_, v)| byte_range(v.trim_ascii(), unit, total))
                    .and_then(|(_, part)| part);
                let Some((first, last)) = part else {
                    return Ok(whole);
                };
                let (Ok(from), Ok(to)) = (usize::try_from(first), usize::try_from(last)) else {
                    return Ok(whole);
                };
                if from > to || to >= whole.len() {
                    return Ok(whole);
                }
                rctx.range = Some((first, last, total));
                Ok(whole.slice(from..=to))
            }
            CompiledBody::Encoded { inner, coding } => {
                let raw = self.render_body(inner, rctx)?;
                let out = coding.encode(&raw);
                if out.len() > max {
                    return Err(RenderError::TooLarge(max));
                }
                Ok(Bytes::from(out))
            }
        }
    }

    fn render_header(
        h: &HeaderTemplate,
        rctx: &mut RenderCtx<'_>,
    ) -> Result<PlannedHeader, RenderError> {
        Ok(match h {
            HeaderTemplate::Pair {
                name,
                separator,
                value,
            } => PlannedHeader::Pair {
                name: Bytes::from(name.clone()),
                separator: Bytes::from(separator.clone()),
                value: Bytes::from(rctx.render(value)?),
            },
            HeaderTemplate::Raw(t) => PlannedHeader::Raw(Bytes::from(rctx.render(t)?)),
        })
    }

    fn render_http(
        &self,
        h: &HttpTemplate,
        rctx: &mut RenderCtx<'_>,
    ) -> Result<HttpMessage, RenderError> {
        let body = self.render_body(&h.body, rctx)?;
        rctx.body_len = Some(body.len());
        let status_line = Bytes::from(rctx.render(&h.status)?);
        let headers = h
            .headers
            .iter()
            .map(|x| Self::render_header(x, rctx))
            .collect::<Result<Vec<_>, _>>()?;
        let framing = if !h.send_body {
            Framing::NoBody
        } else {
            match &h.framing {
                FramingTemplate::ContentLength => Framing::ContentLength,
                FramingTemplate::CloseDelimited => Framing::CloseDelimited,
                FramingTemplate::None => Framing::NoBody,
                FramingTemplate::Chunked {
                    sizes,
                    rest,
                    tail,
                    upper,
                    width,
                    trailers,
                } => Framing::Chunked(ChunkPlan {
                    sizes: chunk_sizes(body.len(), sizes, *rest, tail),
                    upper: *upper,
                    width: *width,
                    trailers: trailers
                        .iter()
                        .map(|x| Self::render_header(x, rctx))
                        .collect::<Result<Vec<_>, _>>()?,
                }),
            }
        };
        Ok(HttpMessage {
            status_code: parse_status_code(&status_line),
            status_line,
            headers,
            line_ending: h.line_ending,
            body,
            framing,
        })
    }

    /// Renders one of the profile's `texts` (banners and other non-HTTP strings). Texts that
    /// read only persona facts and literals are rendered once and cached.
    pub async fn render_text(
        &self,
        name: &str,
        req: &TextRequest<'_>,
    ) -> Result<Vec<u8>, RenderError> {
        let c = self.compiled();
        let (index, _, (t, stateful)) = c
            .texts
            .get_full(name)
            .ok_or_else(|| RenderError::UnknownTemplate(name.to_owned()))?;
        let ids = self.scope_ids(req.conn, req.actor);
        let mut rctx = RenderCtx::new(self.render_env(), &ids);
        rctx.conn = req.conn;
        rctx.inputs = req.inputs;
        if self.text_cacheable.get(index).copied().unwrap_or(false) {
            return self
                .cached(CacheKey::Text(index), || rctx.render(t).map(Bytes::from))
                .map(|b| b.to_vec());
        }
        rctx.prefetch(self.deps.store.as_ref(), &self.ttls, stateful)
            .await?;
        rctx.render(t)
    }

    /// Renders the seeded content of an enabled pack, for the virtual filesystem. Pass the
    /// same `actor` as to [`Runtime::respond`] so actor-scoped values agree with what the
    /// HTTP answers disclosed. Content that reads only persona facts and literals is
    /// rendered once and cached.
    pub async fn seeded_files(
        &self,
        pack: &str,
        conn: Option<&ConnInfo>,
        actor: Option<&str>,
    ) -> Result<Vec<SeededFile>, RenderError> {
        let c = self.compiled();
        let Some(pi) = c
            .packs
            .iter()
            .position(|p| p.spec.id == pack)
            .filter(|&i| self.pack_on(Some(i)))
        else {
            return Err(RenderError::UnknownTemplate(format!("pack {pack}")));
        };
        let ids = self.scope_ids(conn, actor);
        let mut out = Vec::new();
        let seeded = c.packs.get(pi).map(|p| p.seeded.as_slice()).unwrap_or(&[]);
        for (si, s) in seeded.iter().enumerate() {
            let mut rctx = RenderCtx::new(self.render_env(), &ids);
            rctx.conn = conn;
            let content = if self.seeded_fixed(pi, si) {
                self.cached(CacheKey::Seeded(pi, si), || {
                    self.render_body(&s.body, &mut rctx)
                })?
            } else {
                rctx.prefetch(self.deps.store.as_ref(), &self.ttls, &s.stateful_vars)
                    .await?;
                self.render_body(&s.body, &mut rctx)?
            };
            out.push(SeededFile {
                id: s.id.clone(),
                path: s.path.clone(),
                content,
                metadata: s.metadata.clone(),
                honeytokens: rctx.emissions(),
            });
        }
        Ok(out)
    }
}

/// Name of a planned header (`Raw` lines: the bytes before `:`).
fn header_name(h: &PlannedHeader) -> Option<&[u8]> {
    match h {
        PlannedHeader::Pair { name, .. } => Some(name.as_ref()),
        PlannedHeader::Raw(line) => line
            .iter()
            .position(|&b| b == b':')
            .and_then(|p| line.get(..p))
            .map(<[u8]>::trim_ascii),
    }
}

/// A handler scope's map from its stored value (absent or unreadable: empty).
fn handler_map(raw: Option<serde_json::Value>) -> BTreeMap<String, HandlerValue> {
    raw.and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default()
}

/// Applies mutations one by one, skipping those that would exceed the bounds.
fn apply_bounded(
    mut map: BTreeMap<String, HandlerValue>,
    muts: &[&HandlerMutation],
    max_keys: usize,
    max_bytes: usize,
) -> BTreeMap<String, HandlerValue> {
    for m in muts {
        let prev = map.get(&m.key).cloned();
        crate::hooks::apply_op(&mut map, &m.key, &m.op);
        let size = serde_json::to_vec(&map).map_or(usize::MAX, |v| v.len());
        if map.len() > max_keys || size > max_bytes {
            tracing::debug!(key = %m.key, "handler state mutation skipped: state limits");
            match prev {
                Some(v) => {
                    map.insert(m.key.clone(), v);
                }
                None => {
                    map.remove(&m.key);
                }
            }
        }
    }
    map
}

/// Rewrites a `Content-Length` whose value is `old` to `new`.
fn fix_content_length(headers: &mut [PlannedHeader], old: usize, new: usize) {
    let old_s = old.to_string();
    let new_s = new.to_string();
    for h in headers {
        match h {
            PlannedHeader::Pair { name, value, .. } => {
                if name.eq_ignore_ascii_case(b"content-length")
                    && value.trim_ascii() == old_s.as_bytes()
                {
                    *value = Bytes::from(new_s.clone());
                }
            }
            PlannedHeader::Raw(line) => {
                let Some(p) = line.iter().position(|&b| b == b':') else {
                    continue;
                };
                let (Some(n), Some(v)) = (line.get(..p), line.get(p + 1..)) else {
                    continue;
                };
                if !n.trim_ascii().eq_ignore_ascii_case(b"content-length")
                    || v.trim_ascii() != old_s.as_bytes()
                {
                    continue;
                }
                let lead = v.len() - v.trim_ascii_start().len();
                let trail = v.len() - v.trim_ascii_end().len();
                let mut out = Vec::with_capacity(line.len() + 8);
                out.extend_from_slice(line.get(..p + 1 + lead).unwrap_or_default());
                out.extend_from_slice(new_s.as_bytes());
                out.extend_from_slice(line.get(line.len() - trail..).unwrap_or_default());
                *line = Bytes::from(out);
            }
        }
    }
}

/// Substitutes a minted honeytoken for its placeholder in a handler's message.
fn substitute(
    m: &mut PlannedMessage,
    needle: &[u8],
    with: &[u8],
    max: usize,
) -> Result<(), String> {
    let too_large = || format!("answer exceeds {max} bytes once honeytokens are substituted");
    match m {
        PlannedMessage::Raw(b) => {
            if let Some(n) = replace_all(b, needle, with) {
                if n.len() > max {
                    return Err(too_large());
                }
                *b = Bytes::from(n);
            }
        }
        PlannedMessage::Http(h) => {
            for hd in &mut h.headers {
                let slot = match hd {
                    PlannedHeader::Pair { value, .. } => value,
                    PlannedHeader::Raw(line) => line,
                };
                if let Some(n) = replace_all(slot, needle, with) {
                    if n.len() > max {
                        return Err(too_large());
                    }
                    *slot = Bytes::from(n);
                }
            }
            let old = h.body.len();
            if let Some(n) = replace_all(&h.body, needle, with) {
                if n.len() > max {
                    return Err(too_large());
                }
                let new = n.len();
                h.body = Bytes::from(n);
                fix_content_length(&mut h.headers, old, new);
            }
        }
    }
    Ok(())
}

/// Pack that owns a variable (directly, or through its route).
fn var_pack(c: &CompiledProfile, v: &CompiledVar) -> Option<usize> {
    if let Some(id) = v.owner.strip_prefix("pack/") {
        return c.packs.iter().position(|p| p.spec.id == id);
    }
    if let Some(id) = v.owner.strip_prefix("route/") {
        return c.routes.iter().find(|r| r.id == id).and_then(|r| r.pack);
    }
    None
}

/// The answer to a `HEAD` request given what a `GET` would have been sent: the head alone, with
/// its headers unchanged (the length announced is that of the body not sent). A raw answer
/// that does not start with a status line is all body: nothing of it is sent.
fn head_only(message: PlannedMessage) -> PlannedMessage {
    match message {
        PlannedMessage::Http(mut m) => {
            m.framing = Framing::NoBody;
            PlannedMessage::Http(m)
        }
        PlannedMessage::Raw(mut b) => {
            let head = if b.starts_with(b"HTTP/") {
                raw_head_len(&b)
            } else {
                0
            };
            b.truncate(head);
            PlannedMessage::Raw(b)
        }
    }
}

/// Length of a raw HTTP answer up to the end of its final head (interim heads included);
/// everything when it is not an HTTP answer or has no such end.
fn raw_head_len(b: &[u8]) -> usize {
    let mut at = 0usize;
    loop {
        let rest = b.get(at..).unwrap_or_default();
        if !rest.starts_with(b"HTTP/") {
            return b.len();
        }
        // The blank line, with either line ending.
        let end = rest.iter().enumerate().find_map(|(i, &c)| {
            let tail = rest.get(i.saturating_add(1)..).unwrap_or_default();
            if c != b'\n' {
                None
            } else if tail.starts_with(b"\r\n") {
                Some(i.saturating_add(3))
            } else if tail.starts_with(b"\n") {
                Some(i.saturating_add(2))
            } else {
                None
            }
        });
        let Some(end) = end else {
            return b.len();
        };
        let interim = rest
            .split(|&c| c == b' ')
            .nth(1)
            .is_some_and(|code| code.starts_with(b"1"));
        at = at.saturating_add(end);
        if !interim {
            return at;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunking() {
        assert_eq!(chunk_sizes(10, &[3, 3], 2, &[]), vec![3, 3, 2, 2]);
        assert_eq!(chunk_sizes(10, &[3], 0, &[]), vec![3, 7]);
        assert_eq!(chunk_sizes(2, &[3, 3], 0, &[]), vec![2]);
        assert_eq!(chunk_sizes(0, &[3], 0, &[]), Vec::<usize>::new());
        // The end of the body keeps its chunks; the one before them takes the difference.
        assert_eq!(chunk_sizes(10, &[], 0, &[3]), vec![7, 3]);
        assert_eq!(chunk_sizes(13, &[2], 0, &[3, 1]), vec![2, 7, 3, 1]);
        assert_eq!(chunk_sizes(2, &[4], 0, &[3]), vec![2]);
        assert_eq!(chunk_sizes(4, &[], 0, &[usize::MAX, usize::MAX]), vec![4]);
        let many = chunk_sizes(1 << 20, &[], 1, &[]);
        assert_eq!(many.len(), MAX_CHUNKS);
        assert_eq!(many.iter().sum::<usize>(), 1 << 20);
    }

    #[test]
    fn build_patterns() {
        assert!(build_matches("7.0.*", "7.0.12"));
        assert!(!build_matches("7.0.*", "7.2.0"));
        assert!(build_matches("7.0.12", "7.0.12"));
    }
}

#[cfg(test)]
mod head_tests {
    use proptest::prelude::*;

    use super::raw_head_len;

    #[test]
    fn a_raw_answer_is_cut_after_its_final_head() {
        for (answer, kept) in [
            (&b"HTTP/1.1 200 OK\r\nA: b\r\n\r\nbody"[..], 25),
            (b"HTTP/1.0 200 OK\n\nbody", 17),
            (b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\nx", 44),
            // No blank line, or not an HTTP answer: sent as it is.
            (b"HTTP/1.1 200 OK\r\nA: b\r\n", 23),
            (b"<html>\r\n\r\nbad request</html>", 28),
            (b"", 0),
        ] {
            assert_eq!(
                raw_head_len(answer),
                kept,
                "{:?}",
                String::from_utf8_lossy(answer)
            );
        }
    }

    proptest! {
        #[test]
        fn any_bytes_are_cut_within_bounds(tail in proptest::collection::vec(any::<u8>(), 0..400)) {
            let mut b = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/".to_vec();
            b.extend_from_slice(&tail);
            prop_assert!(raw_head_len(&b) <= b.len());
            prop_assert!(raw_head_len(&tail) <= tail.len());
        }
    }
}
