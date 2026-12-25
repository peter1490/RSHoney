//! Rendering: evaluating templates and variables against a request, facts and state.

use std::collections::HashMap;
use std::time::Duration;

use rsh_base::{ConnInfo, Env};

use crate::cond::RequestCounts;
use crate::error::RenderError;
use crate::generators::{Gen, GenContext, digest, now_nanos};
use crate::hooks::{HoneytokenRequest, HoneytokenSource};
use crate::model::{CompiledVar, HoneytokenDecl, Limits};
use crate::plan::HoneytokenEmission;
use crate::request::RequestParts;
use crate::spec::ValueScope;
use crate::state::{FlowInstance, ScopeKey, StateKey, StateStore, bytes_to_json, json_to_bytes};
use crate::template::Encoder;
use crate::template::{
    AuthField, Expr, RangeField, ReqPart, Seg, Source, Template, VarId, scalar_bytes,
};

/// Identity strings used for state keys and honeytoken requests.
#[derive(Clone, Debug, Default)]
pub(crate) struct ScopeIds {
    pub decoy: String,
    pub profile: String,
    pub session: String,
    pub actor: String,
}

impl ScopeIds {
    pub(crate) fn key(&self, scope: ValueScope, name: String) -> StateKey {
        let scope = match scope {
            ValueScope::Request | ValueScope::Session => ScopeKey::Session(self.session.clone()),
            ValueScope::Actor => ScopeKey::Actor(self.actor.clone()),
            ValueScope::Decoy => ScopeKey::Decoy,
        };
        StateKey {
            decoy: self.decoy.clone(),
            profile: self.profile.clone(),
            scope,
            name,
        }
    }
}

/// Expiry applied to stored state, by scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateTtls {
    pub session: Option<Duration>,
    pub actor: Option<Duration>,
    pub decoy: Option<Duration>,
}

impl Default for StateTtls {
    fn default() -> Self {
        Self {
            session: Some(Duration::from_secs(24 * 3600)),
            actor: Some(Duration::from_secs(90 * 24 * 3600)),
            decoy: None,
        }
    }
}

impl StateTtls {
    pub(crate) fn for_scope(&self, s: ValueScope) -> Option<Duration> {
        match s {
            ValueScope::Request | ValueScope::Session => self.session,
            ValueScope::Actor => self.actor,
            ValueScope::Decoy => self.decoy,
        }
    }
}

/// Authentication facts usable as `auth.*`.
#[derive(Clone, Debug, Default)]
pub(crate) struct AuthSummary {
    pub username: Option<Vec<u8>>,
    pub domain: Option<Vec<u8>>,
    pub principal: Option<Vec<u8>>,
    pub challenge: Option<Vec<u8>>,
}

/// Immutable rendering environment.
#[derive(Clone, Copy)]
pub(crate) struct RenderEnv<'a> {
    pub env: &'a dyn Env,
    pub facts: &'a serde_json::Value,
    pub vars: &'a [CompiledVar],
    pub encoders: &'a [Encoder],
    pub honeytokens: &'a [HoneytokenDecl],
    pub honeytoken_source: Option<&'a dyn HoneytokenSource>,
    pub limits: &'a Limits,
    /// Variables with a reference value render it.
    pub pin_reference: bool,
}

/// Rendering state carried from one attempt of an answer to the next (and from a request's
/// head to its answer).
#[derive(Clone, Debug, Default)]
pub(crate) struct RenderCarry {
    memo: HashMap<VarId, Vec<u8>>,
    honeytoken_memo: HashMap<usize, Vec<u8>>,
    emitted: Vec<usize>,
}

/// Mutable per-render state.
pub(crate) struct RenderCtx<'a> {
    pub re: RenderEnv<'a>,
    pub ids: &'a ScopeIds,
    pub req: Option<&'a RequestParts<'a>>,
    pub conn: Option<&'a ConnInfo>,
    pub params: &'a [(String, Vec<u8>)],
    pub flows: &'a [FlowInstance],
    pub auth: Option<&'a AuthSummary>,
    pub inputs: &'a [(&'a str, &'a [u8])],
    pub body_len: Option<usize>,
    /// First byte, last byte and whole length of the part of the body being served.
    pub range: Option<(u64, u64, u64)>,
    /// Request counts of this request (`request_count(…)`).
    pub counts: RequestCounts,
    memo: HashMap<VarId, Vec<u8>>,
    honeytoken_memo: HashMap<usize, Vec<u8>>,
    emitted: Vec<usize>,
    depth: u32,
}

impl<'a> RenderCtx<'a> {
    pub(crate) fn new(re: RenderEnv<'a>, ids: &'a ScopeIds) -> Self {
        Self {
            re,
            ids,
            req: None,
            conn: None,
            params: &[],
            flows: &[],
            auth: None,
            inputs: &[],
            body_len: None,
            range: None,
            counts: RequestCounts::default(),
            memo: HashMap::new(),
            honeytoken_memo: HashMap::new(),
            emitted: Vec::new(),
            depth: 0,
        }
    }

    /// Keeps what must not change when an answer is rendered again after a state conflict:
    /// prefetched stateful values (their counters were already advanced) and resolved
    /// honeytokens. Values computed from request-scope generators are dropped, so they see
    /// the reloaded flows.
    pub(crate) fn take_carry(&mut self) -> RenderCarry {
        let vars = self.re.vars;
        let memo = std::mem::take(&mut self.memo)
            .into_iter()
            .filter(|(id, _)| vars.get(*id).is_some_and(CompiledVar::stateful))
            .collect();
        RenderCarry {
            memo,
            honeytoken_memo: std::mem::take(&mut self.honeytoken_memo),
            emitted: std::mem::take(&mut self.emitted),
        }
    }

    /// Restores [`RenderCtx::take_carry`].
    pub(crate) fn restore(&mut self, carry: RenderCarry) {
        self.memo.extend(carry.memo);
        self.honeytoken_memo.extend(carry.honeytoken_memo);
        for i in carry.emitted {
            if !self.emitted.contains(&i) {
                self.emitted.push(i);
            }
        }
    }

    /// Honeytokens emitted so far, in first-use order.
    pub(crate) fn emissions(&self) -> Vec<HoneytokenEmission> {
        self.emitted
            .iter()
            .filter_map(|&i| self.re.honeytokens.get(i))
            .map(|d| HoneytokenEmission {
                token: d.id.clone(),
                kind: d.kind.clone(),
                pack: d.pack.clone(),
                value: None,
            })
            .collect()
    }

    /// Renders a template.
    pub(crate) fn render(&mut self, t: &Template) -> Result<Vec<u8>, RenderError> {
        let mut out = Vec::new();
        self.render_into(t, &mut out)?;
        Ok(out)
    }

    /// Renders a template, appending to `out`.
    pub(crate) fn render_into(
        &mut self,
        t: &Template,
        out: &mut Vec<u8>,
    ) -> Result<(), RenderError> {
        let max = self.re.limits.max_render_bytes;
        for seg in &t.segs {
            match seg {
                Seg::Lit(b) => out.extend_from_slice(b),
                Seg::Expr(e) => {
                    let v = self.eval_expr(e)?;
                    out.extend_from_slice(&v);
                }
            }
            if out.len() > max {
                return Err(RenderError::TooLarge(max));
            }
        }
        Ok(())
    }

    fn eval_expr(&mut self, e: &Expr) -> Result<Vec<u8>, RenderError> {
        let mut v = self.source(&e.source)?.unwrap_or_default();
        for f in &e.filters {
            v = f.apply(self.re.encoders, v);
            if v.len() > self.re.limits.max_render_bytes {
                return Err(RenderError::TooLarge(self.re.limits.max_render_bytes));
            }
        }
        Ok(v)
    }

    fn reflect(&self, v: &[u8]) -> Vec<u8> {
        v[..v.len().min(self.re.limits.max_reflect_bytes)].to_vec()
    }

    fn req_part(&self, p: &ReqPart) -> Result<Option<Vec<u8>>, RenderError> {
        if let ReqPart::PeerIp
        | ReqPart::PeerPort
        | ReqPart::LocalIp
        | ReqPart::LocalPort
        | ReqPart::LocalHost
        | ReqPart::Sni = p
        {
            let Some(conn) = self.conn else {
                return Err(RenderError::NoRequest(format!("{p:?}")));
            };
            return Ok(match p {
                ReqPart::PeerIp => Some(conn.peer.ip().to_string().into_bytes()),
                ReqPart::PeerPort => Some(conn.peer.port().to_string().into_bytes()),
                ReqPart::LocalIp => Some(conn.local.ip().to_string().into_bytes()),
                ReqPart::LocalPort => Some(conn.local.port().to_string().into_bytes()),
                ReqPart::LocalHost => Some(match conn.local.ip() {
                    std::net::IpAddr::V4(a) => a.to_string().into_bytes(),
                    std::net::IpAddr::V6(a) => format!("[{a}]").into_bytes(),
                }),
                _ => conn
                    .tls
                    .as_ref()
                    .and_then(|t| t.sni.as_ref())
                    .map(|s| self.reflect(s.as_bytes())),
            });
        }
        let Some(req) = self.req else {
            return Err(RenderError::NoRequest(format!("{p:?}")));
        };
        let v: Option<&[u8]> = match p {
            ReqPart::Method => Some(&req.view.method),
            ReqPart::Target => Some(&req.view.target),
            ReqPart::Path => Some(req.path),
            ReqPart::Query => req.query,
            ReqPart::Version => Some(&req.view.version),
            ReqPart::Body => Some(req.body),
            ReqPart::Host => req.header(b"host"),
            ReqPart::HostName => req.header(b"host").map(crate::request::host_name),
            ReqPart::Header(n) => req.header(n),
            ReqPart::QueryParam(n) => RequestParts::field(req.query_params(), n),
            ReqPart::Form(n) => RequestParts::field(req.form(), n),
            ReqPart::Cookie(n) => RequestParts::field(req.cookies(), n),
            ReqPart::Xml(n) => req.xml_text(n),
            _ => None,
        };
        Ok(v.map(|v| self.reflect(v)))
    }

    /// Value of a source; `None` when an optional part is absent.
    fn source(&mut self, s: &Source) -> Result<Option<Vec<u8>>, RenderError> {
        match s {
            Source::Var(id) => self.eval_var(*id).map(Some),
            Source::Fact(p) => p
                .scalar(self.re.facts)
                .map(Some)
                .ok_or_else(|| RenderError::Fact(p.dotted.clone())),
            Source::Req(p) => self.req_part(p),
            Source::Param(n) => Ok(self
                .params
                .iter()
                .find(|(k, _)| k == n)
                .map(|(_, v)| self.reflect(v))),
            Source::FlowState(i) => Ok(self.flows.get(*i).map(|f| f.state.clone().into_bytes())),
            Source::FlowVar(i, n) => Ok(self
                .flows
                .get(*i)
                .and_then(|f| f.vars.get(n))
                .map(|v| v.to_bytes())),
            Source::BodyLength => Ok(Some(self.body_len.unwrap_or(0).to_string().into_bytes())),
            Source::Range(field) => Ok(self.range.map(|(first, last, total)| {
                match field {
                    RangeField::First => first,
                    RangeField::Last => last,
                    RangeField::Total => total,
                }
                .to_string()
                .into_bytes()
            })),
            Source::Honeytoken(i) => self.honeytoken(*i).map(Some),
            Source::Auth(f) => {
                let a = self.auth;
                Ok(a.and_then(|a| match f {
                    AuthField::Username => a.username.clone(),
                    AuthField::Domain => a.domain.clone(),
                    AuthField::Principal => a.principal.clone(),
                    AuthField::Challenge => a.challenge.clone(),
                }))
            }
            Source::Input(n) => Ok(self
                .inputs
                .iter()
                .find(|(k, _)| k == n)
                .map(|(_, v)| v.to_vec())),
            Source::RequestCount(f) => {
                let n = self.counts.get(f.scope).ok_or_else(|| {
                    RenderError::State(format!("request count of scope {:?} unavailable", f.scope))
                })?;
                Ok(Some(f.value(n).to_string().into_bytes()))
            }
        }
    }

    fn honeytoken(&mut self, i: usize) -> Result<Vec<u8>, RenderError> {
        if let Some(v) = self.honeytoken_memo.get(&i) {
            return Ok(v.clone());
        }
        let decl = self
            .re
            .honeytokens
            .get(i)
            .ok_or_else(|| RenderError::Honeytoken(format!("#{i}")))?;
        let src = self
            .re
            .honeytoken_source
            .ok_or_else(|| RenderError::Honeytoken(decl.id.clone()))?;
        let value = src
            .resolve(&HoneytokenRequest {
                decoy: &self.ids.decoy,
                profile: &self.ids.profile,
                pack: decl.pack.as_deref(),
                token: &decl.id,
                kind: &decl.kind,
                session: self.conn.map(|c| c.session_id.as_str()),
            })
            .ok_or_else(|| RenderError::Honeytoken(decl.id.clone()))?
            .into_bytes();
        self.honeytoken_memo.insert(i, value.clone());
        self.emitted.push(i);
        Ok(value)
    }

    /// Value of a variable (memoised).
    pub(crate) fn eval_var(&mut self, id: VarId) -> Result<Vec<u8>, RenderError> {
        if let Some(v) = self.memo.get(&id) {
            return Ok(v.clone());
        }
        let var = self.re.vars.get(id).ok_or_else(|| RenderError::Generator {
            name: format!("#{id}"),
            message: "unknown variable".into(),
        })?;
        if var.stateful() {
            return Err(RenderError::StateRequired(var.name.clone()));
        }
        let v = self.generate(id)?;
        self.memo.insert(id, v.clone());
        Ok(v)
    }

    /// Generates a fresh value for a variable, ignoring its scope.
    pub(crate) fn generate(&mut self, id: VarId) -> Result<Vec<u8>, RenderError> {
        let vars = self.re.vars;
        let var = vars.get(id).ok_or_else(|| RenderError::Generator {
            name: format!("#{id}"),
            message: "unknown variable".into(),
        })?;
        if self.depth >= self.re.limits.max_eval_depth {
            return Err(RenderError::TooDeep(self.re.limits.max_eval_depth));
        }
        self.depth += 1;
        let r = self.run_gen(var);
        self.depth -= 1;
        r
    }

    fn run_gen(&mut self, var: &CompiledVar) -> Result<Vec<u8>, RenderError> {
        if self.re.pin_reference
            && let Some(v) = &var.reference
        {
            return Ok(v.clone());
        }
        let env = self.re.env;
        match &var.generator {
            Gen::Literal(b) => Ok(b.clone()),
            Gen::Fact(p) => p
                .scalar(self.re.facts)
                .ok_or_else(|| RenderError::Fact(p.dotted.clone())),
            Gen::Template(t) => self.render(t),
            Gen::Clock {
                format,
                offset_secs,
            } => {
                let n = now_nanos(env)
                    .saturating_add(i128::from(*offset_secs).saturating_mul(1_000_000_000));
                format.format(n)
            }
            Gen::FileTime { from, format } => format.format(from.nanos(self.re.facts)?),
            Gen::Uptime { boot, unit, number } => {
                let up = now_nanos(env)
                    .saturating_sub(boot.nanos(self.re.facts)?)
                    .max(0);
                Ok(number.format(unit.count(up)))
            }
            Gen::Random(r) => Ok(r.generate(env)),
            Gen::Counter { .. } => Err(RenderError::StateRequired(var.name.clone())),
            Gen::Reflect {
                expr,
                max_len,
                default,
                only,
                otherwise,
            } => {
                let accepted = self
                    .source(&expr.source)?
                    .filter(|v| only.as_ref().is_none_or(|re| re.is_match(v)));
                let mut v = match (accepted, otherwise) {
                    (Some(v), _) => v,
                    (None, Some(t)) => self.render(t)?,
                    (None, None) => return Ok(default.clone()),
                };
                if let Some(m) = max_len {
                    v.truncate(*m);
                }
                for f in &expr.filters {
                    v = f.apply(self.re.encoders, v);
                }
                Ok(v)
            }
            Gen::Digest {
                algorithm,
                of,
                encoding,
                truncate,
            } => {
                let input = self.render(of)?;
                let mut d = digest(*algorithm, *encoding, &input);
                if let Some(t) = truncate {
                    d.truncate(*t);
                }
                Ok(d)
            }
            Gen::Ext { kind, generator } => generator
                .generate(&GenContext {
                    env,
                    facts: self.re.facts,
                    request: self.req.map(|r| r.view),
                    conn: self.conn,
                })
                .map_err(|message| RenderError::Generator {
                    name: kind.clone(),
                    message,
                }),
        }
    }

    /// Resolves stateful variables (stable values and counters) through `store`,
    /// dependencies first, so that rendering is synchronous afterwards.
    pub(crate) async fn prefetch(
        &mut self,
        store: &dyn StateStore,
        ttls: &StateTtls,
        needed: &[VarId],
    ) -> Result<(), RenderError> {
        for &id in needed {
            if self.memo.contains_key(&id) {
                continue;
            }
            let Some(var) = self.re.vars.get(id) else {
                continue;
            };
            if !var.stateful() {
                continue;
            }
            let key = self.ids.key(var.scope, var.state_name());
            let ttl = ttls.for_scope(var.scope);
            let value = if let Gen::Counter {
                start,
                step,
                number,
            } = &var.generator
            {
                let n = store
                    .increment(&key, 1, ttl)
                    .await
                    .map_err(|e| RenderError::State(e.to_string()))?;
                let v = i128::from(*start).saturating_add(
                    i128::from(n.saturating_sub(1)).saturating_mul(i128::from(*step)),
                );
                number.format(v)
            } else {
                let existing = store
                    .get(&key)
                    .await
                    .map_err(|e| RenderError::State(e.to_string()))?
                    .and_then(|v| json_to_bytes(&v));
                match existing {
                    Some(v) => v,
                    None => {
                        let fresh = self.generate(id)?;
                        let stored = store
                            .put_if_absent(&key, bytes_to_json(&fresh), ttl)
                            .await
                            .map_err(|e| RenderError::State(e.to_string()))?;
                        json_to_bytes(&stored).unwrap_or(fresh)
                    }
                }
            };
            self.memo.insert(id, value);
        }
        Ok(())
    }
}

/// Scalar fact check used at instantiation.
pub(crate) fn fact_is_scalar(facts: &serde_json::Value, p: &crate::template::FactPath) -> bool {
    p.lookup(facts).and_then(scalar_bytes).is_some()
}
