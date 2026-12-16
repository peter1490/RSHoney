//! The Replica runtime: one compiled bundle instantiated for one decoy.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rsh_base::{
    AuthDecision, AuthPolicy, CapturedCredential, CapturedSecret, ConnInfo, Env, RejectAll,
    unix_seconds,
};

use crate::bundle::Bundle;
use crate::cond::{AuthRecord, EvalInput};
use crate::error::{InstantiateError, RenderError, StateError};
use crate::generators::{Gen, TimeSource, fact_time_nanos};
use crate::hooks::{HandlerCall, HandlerHost, HoneytokenSource};
use crate::model::{
    CompiledAction, CompiledBody, CompiledFlow, CompiledProfile, CompiledResponse, CompiledRoute,
    CompiledVar, FramingTemplate, HeaderTemplate, HttpTemplate, RouteKey,
};
use crate::plan::{
    Annotations, ChunkPlan, CredentialAttempt, EarlyAnswer, Framing, HandoffDescriptor,
    HoneytokenEmission, HttpMessage, MatchTier, Miss, MissReason, Outcome, PlannedHeader,
    PlannedMessage, ResponsePlan, ResponseSource, StateChange, VulnAnnotation, parse_status_code,
};
use crate::render::{AuthSummary, RenderCtx, RenderEnv, ScopeIds, StateTtls, fact_is_scalar};
use crate::request::{HttpRequestView, RequestParts, parse_basic};
use crate::spec::{FieldSourceSpec, FlowScopeSpec, SplitDomainSpec, StageSpec, ValueScope};
use crate::state::{FlowInstance, FlowValue, StateKey, StateStore};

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
}

impl RuntimeDeps {
    /// `env` and `store`; every credential rejected; no honeytokens; no handlers.
    pub fn new(env: Arc<dyn Env>, store: Arc<dyn StateStore>) -> Self {
        Self {
            env,
            store,
            auth: Arc::new(RejectAll),
            honeytokens: None,
            handlers: None,
        }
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
}

impl fmt::Debug for RuntimeDeps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeDeps")
            .field("honeytokens", &self.honeytokens.is_some())
            .field("handlers", &self.handlers.is_some())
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
    parametric: Vec<Vec<usize>>,
    class: Vec<Vec<usize>>,
    /// Some route answers before the body (`before_body`).
    early: bool,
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

struct Extracted {
    attempts: Vec<CredentialAttempt>,
    records: Vec<AuthRecord>,
    summary: AuthSummary,
}

/// Most chunks one answer is split into; the remainder goes in the last chunk.
const MAX_CHUNKS: usize = 1 << 16;

fn chunk_sizes(len: usize, sizes: &[usize], rest: usize) -> Vec<usize> {
    let mut out = Vec::new();
    let mut remaining = len;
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
    out
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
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
        };
        let mut unrendered = Vec::new();
        for i in order {
            let r = &c.routes[i];
            match &r.key {
                RouteKey::Exact { method, target } => exact
                    .entry((r.layer, method.clone(), target.clone()))
                    .or_default()
                    .push(i),
                RouteKey::ExactRendered { method, target } => {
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
        if !unrendered.is_empty() {
            return Err(InstantiateError::MissingFacts(unrendered));
        }
        let early = c.routes.iter().any(|r| r.before_body.is_some());
        Ok(Runtime {
            early,
            decoy_id: config.decoy_id,
            facts: config.facts,
            pack_enabled,
            ttls: config.state_ttls,
            deps,
            exact,
            parametric,
            class,
            bundle,
        })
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

    async fn load_flows(&self, ids: &ScopeIds, now: u64) -> Result<Vec<FlowInstance>, StateError> {
        let c = self.compiled();
        let mut out = Vec::with_capacity(c.flows.len());
        for f in &c.flows {
            if !self.pack_on(f.pack) {
                out.push(Self::initial_instance(f, now));
                continue;
            }
            let stored = self.deps.store.get(&self.flow_key(ids, f)).await?;
            let mut inst = stored
                .and_then(|v| serde_json::from_value::<FlowInstance>(v).ok())
                .filter(|i| f.states.contains_key(&i.state))
                .unwrap_or_else(|| Self::initial_instance(f, now));
            for (k, v) in &f.vars {
                inst.vars.entry(k.clone()).or_insert_with(|| v.clone());
            }
            out.push(Self::expire(f, inst, now));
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

    async fn extract_credentials(
        &self,
        parts: &RequestParts<'_>,
        conn: &ConnInfo,
        flows: &[FlowInstance],
    ) -> Extracted {
        let c = self.compiled();
        let mut out = Extracted {
            attempts: Vec::new(),
            records: Vec::new(),
            summary: AuthSummary::default(),
        };
        let input = EvalInput {
            req: parts,
            conn,
            params: &[],
            flows,
            auth: &[],
        };
        for (i, x) in c.credentials.iter().enumerate() {
            if !x.when.eval(&input) {
                continue;
            }
            let mut user = x.username.as_ref().and_then(|s| self.field(parts, s));
            let pass = x.password.as_ref().and_then(|s| self.field(parts, s));
            let mut domain = x.domain.as_ref().and_then(|s| self.field(parts, s));
            if user.is_none() && pass.is_none() {
                continue;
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
            let accepted = matches!(decision, AuthDecision::Accept { .. });
            if out.summary.username.is_none() {
                out.summary.username = user.clone();
                out.summary.domain = domain.clone();
            }
            if let AuthDecision::Accept { principal } = &decision {
                out.summary
                    .principal
                    .get_or_insert_with(|| principal.as_bytes().to_vec());
            }
            out.records.push(AuthRecord {
                extractor: i,
                accepted,
            });
            out.attempts.push(CredentialAttempt {
                extractor: x.id.clone(),
                credential,
                decision,
            });
        }
        out
    }

    fn route_when(&self, r: &CompiledRoute, input: &EvalInput<'_>) -> bool {
        r.when.as_ref().is_none_or(|w| w.eval(input))
    }

    fn select(&self, input: &EvalInput<'_>) -> Selection {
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
                    if self.route_when(r, input) {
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
                if self.route_when(r, &with) {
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
                if !self.route_when(r, input) {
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
                reason: match unvalidated {
                    Some(ri) => MissReason::UnvalidatedClass {
                        rule: c.routes[ri].id.clone(),
                    },
                    None => MissReason::NoRoute,
                },
                layer: Some(li),
                degraded: unvalidated
                    .or_else(|| {
                        first_layer
                            .and_then(|f| c.layers.get(f))
                            .and_then(|l| l.fallback)
                    })
                    .or(layer.fallback)
                    .or(c.miss_fallback),
                near,
            };
        }
        let reason = match (first_layer, unvalidated) {
            (None, _) => MissReason::NoLayer,
            (Some(_), Some(ri)) => MissReason::UnvalidatedClass {
                rule: c.routes[ri].id.clone(),
            },
            (Some(_), None) => MissReason::NoRoute,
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
                .or(c.miss_fallback),
            near,
        }
    }

    /// The answer to a request whose head is complete and whose body has not been read, when
    /// the route it selects answers before the body (`before_body`, FORMAT.md §4.6).
    ///
    /// `request` carries the head; its body and body length are ignored. Routes are selected
    /// as by [`Runtime::respond`], with conditions evaluated on an empty body and as if no
    /// credential was presented; credentials are extracted only once a route answers early.
    /// `None`: read the body, then call [`Runtime::respond`]. Never has side effects when it
    /// returns `None`.
    pub async fn respond_before_body(
        &self,
        request: &HttpRequestView,
        ctx: &RequestContext<'_>,
    ) -> Option<EarlyAnswer> {
        if !self.early {
            return None;
        }
        let c = self.compiled();
        let limits = &c.limits;
        let head = HttpRequestView {
            body: Bytes::new(),
            body_length: 0,
            ..request.clone()
        };
        let parts = RequestParts::new(
            &head,
            limits.max_headers,
            limits.max_inspect_body,
            limits.max_fields,
        );
        let ids = self.scope_ids(Some(ctx.conn), ctx.actor);
        let now = unix_seconds(self.deps.env.as_ref());
        let pre = self.load_flows(&ids, now).await.ok()?;
        let input = EvalInput {
            req: &parts,
            conn: ctx.conn,
            params: &[],
            flows: &pre,
            auth: &[],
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
        let extracted = self.extract_credentials(&parts, ctx.conn, &pre).await;
        let plan = self
            .answer(
                route, tier, source, params, &parts, ctx, &ids, &pre, &extracted, now,
            )
            .await
            .ok()?;
        Some(EarlyAnswer { plan, body })
    }

    /// Answers one request.
    ///
    /// Never fails: problems (state store, rendering, handlers) become a [`Miss`] with a
    /// reason, so the caller can relay to a twin or queue a lab replay.
    pub async fn respond(&self, request: &HttpRequestView, ctx: &RequestContext<'_>) -> Outcome {
        let c = self.compiled();
        let limits = &c.limits;
        let parts = RequestParts::new(
            request,
            limits.max_headers,
            limits.max_inspect_body,
            limits.max_fields,
        );
        let ids = self.scope_ids(Some(ctx.conn), ctx.actor);
        let now = unix_seconds(self.deps.env.as_ref());
        let pre = match self.load_flows(&ids, now).await {
            Ok(f) => f,
            Err(e) => {
                return Outcome::Miss(Miss {
                    reason: MissReason::StateUnavailable {
                        error: e.to_string(),
                    },
                    layer: None,
                    degraded: None,
                    near: Vec::new(),
                    credentials: Vec::new(),
                });
            }
        };
        let extracted = self.extract_credentials(&parts, ctx.conn, &pre).await;
        let input = EvalInput {
            req: &parts,
            conn: ctx.conn,
            params: &[],
            flows: &pre,
            auth: &extracted.records,
        };
        match self.select(&input) {
            Selection::Found {
                route,
                tier,
                source,
                params,
            } => {
                let ans = self
                    .answer(
                        route, tier, source, params, &parts, ctx, &ids, &pre, &extracted, now,
                    )
                    .await;
                match ans {
                    Ok(plan) => Outcome::Answer(plan),
                    Err(reason) => {
                        let layer = c.routes.get(route).map(|r| r.layer);
                        let fallback = layer
                            .and_then(|l| c.layers.get(l))
                            .and_then(|l| l.fallback)
                            .or(c.miss_fallback)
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
                                    &pre,
                                    &extracted,
                                    now,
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
                            &pre,
                            &extracted,
                            now,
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
        pre: &[FlowInstance],
        extracted: &Extracted,
        now: u64,
    ) -> Result<ResponsePlan, MissReason> {
        let c = self.compiled();
        let route = c.routes.get(ri).ok_or(MissReason::NoRoute)?;
        let render_failed = |e: RenderError| MissReason::RenderFailed {
            route: route.id.clone(),
            error: e.to_string(),
        };
        let mut post: Vec<FlowInstance> = pre.to_vec();
        let mut dirty = vec![false; c.flows.len()];
        let mut changes = Vec::new();
        let mut rctx = RenderCtx::new(self.render_env(), ids);
        rctx.req = Some(parts);
        rctx.conn = Some(ctx.conn);
        rctx.params = &params;
        rctx.flows = pre;
        rctx.auth = Some(&extracted.summary);
        rctx.prefetch(self.deps.store.as_ref(), &self.ttls, &route.stateful_vars)
            .await
            .map_err(render_failed)?;

        // Flow transitions.
        for (fi, ev) in &route.events {
            let Some(f) = c.flows.get(*fi) else { continue };
            if !self.pack_on(f.pack) {
                continue;
            }
            let cur = post.get(*fi).map(|i| i.state.clone()).unwrap_or_default();
            let chosen = {
                let input = EvalInput {
                    req: parts,
                    conn: ctx.conn,
                    params: &params,
                    flows: &post,
                    auth: &extracted.records,
                };
                f.transitions.iter().find(|t| {
                    t.on == *ev
                        && (t.from.is_empty() || t.from.contains(&cur))
                        && t.guard.as_ref().is_none_or(|g| g.eval(&input))
                })
            };
            let Some(t) = chosen else {
                changes.push(StateChange {
                    flow: f.id.clone(),
                    event: ev.clone(),
                    from: cur.clone(),
                    to: cur,
                    ignored: true,
                });
                continue;
            };
            let mut sets = Vec::new();
            for a in &t.actions {
                if let CompiledAction::Set(var, tpl) = a {
                    sets.push((var.clone(), rctx.render(tpl).map_err(render_failed)?));
                }
            }
            let Some(inst) = post.get_mut(*fi) else {
                continue;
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
            if let Some(d) = dirty.get_mut(*fi) {
                *d = true;
            }
            changes.push(StateChange {
                flow: f.id.clone(),
                event: ev.clone(),
                from: cur,
                to,
                ignored: false,
            });
        }
        rctx.flows = &post;

        // Message.
        let mut connection = route.connection;
        let mut handler_name = None;
        let message = match &route.response {
            CompiledResponse::Silent => None,
            CompiledResponse::Raw(body) => Some(PlannedMessage::Raw(
                self.render_body(body, &mut rctx).map_err(render_failed)?,
            )),
            CompiledResponse::Http(h) => Some(PlannedMessage::Http(
                self.render_http(h, &mut rctx).map_err(render_failed)?,
            )),
            CompiledResponse::Handler { name, config } => {
                handler_name = Some(name.clone());
                let unavailable = || MissReason::HandlerUnavailable {
                    route: route.id.clone(),
                    handler: name.clone(),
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
                let resp = host
                    .call(HandlerCall {
                        profile: self.bundle.id(),
                        handler: name,
                        module_sha256: &module.sha256,
                        module: &module.bytes,
                        route: &route.id,
                        request: parts.view,
                        conn: ctx.conn,
                        facts: &self.facts,
                        flows: &flows_by_id,
                        params: &params,
                        config,
                    })
                    .await
                    .map_err(|e| MissReason::HandlerFailed {
                        route: route.id.clone(),
                        handler: name.clone(),
                        error: e.0,
                    })?;
                connection = resp.connection;
                resp.status_line.map(|sl| {
                    PlannedMessage::Http(HttpMessage {
                        status_code: parse_status_code(&sl),
                        status_line: sl,
                        headers: resp.headers,
                        line_ending: resp.line_ending,
                        body: resp.body,
                        framing: resp.framing,
                    })
                })
            }
        };

        // Commit state.
        for (fi, f) in c.flows.iter().enumerate() {
            if !dirty.get(fi).copied().unwrap_or(false) {
                continue;
            }
            let Some(inst) = post.get(fi) else { continue };
            let value = serde_json::to_value(inst).map_err(|e| MissReason::StateUnavailable {
                error: e.to_string(),
            })?;
            self.deps
                .store
                .put(&self.flow_key(ids, f), value, self.flow_ttl(f))
                .await
                .map_err(|e| MissReason::StateUnavailable {
                    error: e.to_string(),
                })?;
        }

        let delay = route
            .latency
            .or(c.default_latency)
            .and_then(|i| c.latency.get(i))
            .map_or(Duration::ZERO, |d| d.sample(self.deps.env.as_ref()));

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
            honeytokens: rctx.emissions(),
            state_changes: changes,
            credentials: extracted.attempts.clone(),
            handler: handler_name,
            evidence: route.evidence.clone(),
        };
        Ok(ResponsePlan {
            message,
            connection,
            delay,
            annotations,
        })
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
                self.render_body(&s.body, rctx)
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
                    upper,
                    width,
                    trailers,
                } => Framing::Chunked(ChunkPlan {
                    sizes: chunk_sizes(body.len(), sizes, *rest),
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

    /// Renders one of the profile's `texts` (banners and other non-HTTP strings).
    pub async fn render_text(
        &self,
        name: &str,
        req: &TextRequest<'_>,
    ) -> Result<Vec<u8>, RenderError> {
        let c = self.compiled();
        let (t, stateful) = c
            .texts
            .get(name)
            .ok_or_else(|| RenderError::UnknownTemplate(name.to_owned()))?;
        let ids = self.scope_ids(req.conn, req.actor);
        let mut rctx = RenderCtx::new(self.render_env(), &ids);
        rctx.conn = req.conn;
        rctx.inputs = req.inputs;
        rctx.prefetch(self.deps.store.as_ref(), &self.ttls, stateful)
            .await?;
        rctx.render(t)
    }

    /// Renders the seeded content of an enabled pack, for the virtual filesystem. Pass the
    /// same `actor` as to [`Runtime::respond`] so actor-scoped values agree with what the
    /// HTTP answers disclosed.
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
        for s in &c.packs[pi].seeded {
            let mut rctx = RenderCtx::new(self.render_env(), &ids);
            rctx.conn = conn;
            rctx.prefetch(self.deps.store.as_ref(), &self.ttls, &s.stateful_vars)
                .await?;
            let content = self.render_body(&s.body, &mut rctx)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunking() {
        assert_eq!(chunk_sizes(10, &[3, 3], 2), vec![3, 3, 2, 2]);
        assert_eq!(chunk_sizes(10, &[3], 0), vec![3, 7]);
        assert_eq!(chunk_sizes(2, &[3, 3], 0), vec![2]);
        assert_eq!(chunk_sizes(0, &[3], 0), Vec::<usize>::new());
        let many = chunk_sizes(1 << 20, &[], 1);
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
