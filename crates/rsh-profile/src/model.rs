//! Compiled (validated, resolved) form of a profile.

use std::time::Duration;

use bytes::Bytes;
use indexmap::IndexMap;
use rsh_base::Env;
use serde::{Deserialize, Serialize};

use crate::cond::{BytesMatcher, Cond, PathPattern};
use crate::error::Location;
use crate::generators::Gen;
use crate::plan::{ConnectionDisposition, LineEnding};
use crate::spec::{
    FieldSourceSpec, FlowScopeSpec, PackSpec, SplitDomainSpec, StageSpec, ValueScope,
};
use crate::state::FlowValue;
use crate::template::{Encoder, FactPath, Source, Template, VarId};

/// Runtime limits. Every value bounds memory or time spent on one request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// Body bytes visible to matchers and field parsers.
    pub max_inspect_body: usize,
    /// Maximum size of one rendered message.
    pub max_render_bytes: usize,
    /// Maximum bytes of any reflected request part.
    pub max_reflect_bytes: usize,
    /// Maximum query, form or cookie pairs parsed.
    pub max_fields: usize,
    /// Maximum header lines considered by matchers.
    pub max_headers: usize,
    /// Maximum nesting of variable evaluation.
    pub max_eval_depth: u32,
    /// Maximum near-miss route identifiers reported.
    pub max_near_misses: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_inspect_body: 64 * 1024,
            max_render_bytes: 16 * 1024 * 1024,
            max_reflect_bytes: 8 * 1024,
            max_fields: 256,
            max_headers: 256,
            max_eval_depth: 32,
            max_near_misses: 8,
        }
    }
}

/// A compiled variable.
#[derive(Clone, Debug)]
pub(crate) struct CompiledVar {
    pub name: String,
    /// `profile`, `pack/<id>`, `route/<id>` or `text`.
    pub owner: String,
    pub generator: Gen,
    /// `Request` for per-response values; otherwise the stable or counter scope.
    pub scope: ValueScope,
    pub deps: Vec<VarId>,
    pub location: Location,
}

impl CompiledVar {
    pub(crate) fn stateful(&self) -> bool {
        self.scope != ValueScope::Request
    }

    pub(crate) fn is_counter(&self) -> bool {
        matches!(self.generator, Gen::Counter { .. })
    }

    pub(crate) fn state_name(&self) -> String {
        let kind = if self.is_counter() { "counter" } else { "var" };
        format!("{kind}/{}/{}", self.owner, self.name)
    }
}

/// A honeytoken placeholder.
#[derive(Clone, Debug)]
pub(crate) struct HoneytokenDecl {
    pub id: String,
    pub kind: String,
    pub pack: Option<String>,
}

/// A fact referenced somewhere in the profile.
#[derive(Clone, Debug)]
pub(crate) struct FactRef {
    pub path: FactPath,
    pub location: Location,
    pub pack: Option<usize>,
}

/// A layer.
#[derive(Clone, Debug)]
pub(crate) struct CompiledLayer {
    pub id: String,
    pub answers_when: Option<Cond>,
    pub next_on_no_match: bool,
    pub fallback: Option<usize>,
}

/// Matching key of a route.
// Built once per route at load time; boxing would only add indirection on the hot path.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
pub(crate) enum RouteKey {
    Exact {
        method: Vec<u8>,
        target: Vec<u8>,
    },
    /// Exact key whose target is rendered from the decoy's facts at instantiation.
    ExactRendered {
        method: Vec<u8>,
        target: Template,
    },
    Parametric {
        method: Option<BytesMatcher>,
        pattern: PathPattern,
        query: Option<BytesMatcher>,
    },
    Class {
        validated: bool,
    },
}

/// A header template.
#[derive(Clone, Debug)]
pub(crate) enum HeaderTemplate {
    Pair {
        name: Vec<u8>,
        separator: Vec<u8>,
        value: Template,
    },
    Raw(Template),
}

/// A body template.
#[derive(Clone, Debug)]
pub(crate) enum CompiledBody {
    Empty,
    Static(Bytes),
    Template(Template),
    Spliced {
        base: Bytes,
        /// (offset, length, value), sorted and non-overlapping.
        splices: Vec<(usize, usize, Template)>,
    },
    Seeded {
        pack: usize,
        index: usize,
    },
}

/// Framing template.
#[derive(Clone, Debug)]
pub(crate) enum FramingTemplate {
    ContentLength,
    CloseDelimited,
    None,
    Chunked {
        sizes: Vec<usize>,
        rest: usize,
        upper: bool,
        width: usize,
        trailers: Vec<HeaderTemplate>,
    },
}

/// HTTP message template.
#[derive(Clone, Debug)]
pub(crate) struct HttpTemplate {
    pub status: Template,
    pub headers: Vec<HeaderTemplate>,
    pub body: CompiledBody,
    pub framing: FramingTemplate,
    pub line_ending: LineEnding,
    pub send_body: bool,
}

/// What a route answers with.
#[derive(Clone, Debug)]
pub(crate) enum CompiledResponse {
    Http(HttpTemplate),
    Raw(CompiledBody),
    Handler {
        name: String,
        config: serde_json::Value,
    },
    Silent,
}

/// A route.
#[derive(Clone, Debug)]
pub(crate) struct CompiledRoute {
    pub id: String,
    pub layer: usize,
    pub key: RouteKey,
    pub when: Option<Cond>,
    pub priority: i32,
    pub response: CompiledResponse,
    pub connection: ConnectionDisposition,
    pub latency: Option<usize>,
    /// (flow index, event).
    pub events: Vec<(usize, String)>,
    pub signature: Option<String>,
    pub pack: Option<usize>,
    pub stage: Option<StageSpec>,
    pub handoff: bool,
    pub evidence: Option<String>,
    /// Declaration order across the bundle (file path order, then position).
    pub order: usize,
    /// Stateful variables to prefetch, dependencies first.
    pub stateful_vars: Vec<VarId>,
    /// Answers before the body is read (`before_body`).
    pub before_body: Option<crate::spec::BodyFate>,
}

/// A flow action.
#[derive(Clone, Debug)]
pub(crate) enum CompiledAction {
    Set(String, Template),
    Incr(String, i64),
    Reset(String),
    ResetAll,
}

/// A transition.
#[derive(Clone, Debug)]
pub(crate) struct CompiledTransition {
    pub on: String,
    pub from: Vec<String>,
    pub guard: Option<Cond>,
    pub to: Option<String>,
    pub actions: Vec<CompiledAction>,
}

/// A flow state.
#[derive(Clone, Debug)]
pub(crate) struct CompiledState {
    pub expires_after_secs: Option<u64>,
    pub then: Option<String>,
    pub reset_on_expiry: Vec<String>,
}

/// A flow.
#[derive(Clone, Debug)]
pub(crate) struct CompiledFlow {
    pub id: String,
    pub scope: FlowScopeSpec,
    pub initial: String,
    pub ttl: Option<Duration>,
    pub vars: IndexMap<String, FlowValue>,
    pub states: IndexMap<String, CompiledState>,
    pub transitions: Vec<CompiledTransition>,
    pub pack: Option<usize>,
}

/// Seeded content of a pack.
#[derive(Clone, Debug)]
pub(crate) struct CompiledSeeded {
    pub id: String,
    pub path: String,
    pub body: CompiledBody,
    pub metadata: serde_json::Value,
    pub stateful_vars: Vec<VarId>,
}

/// A vuln pack.
#[derive(Clone, Debug)]
pub(crate) struct CompiledPack {
    pub spec: PackSpec,
    pub seeded: Vec<CompiledSeeded>,
}

/// A credential extractor.
#[derive(Clone, Debug)]
pub(crate) struct CompiledCredential {
    pub id: String,
    pub when: Cond,
    pub mechanism: String,
    pub username: Option<FieldSourceSpec>,
    pub password: Option<FieldSourceSpec>,
    pub domain: Option<FieldSourceSpec>,
    pub split_domain: SplitDomainSpec,
}

/// A latency distribution (microseconds).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Distribution {
    Fixed(u64),
    Quantiles(Vec<u64>),
    Histogram {
        from: u64,
        buckets: Vec<(u64, u32)>,
        total: u64,
    },
}

fn uniform(env: &dyn Env, lo: u64, hi: u64) -> u64 {
    if hi <= lo {
        return lo;
    }
    let span = hi - lo;
    let r = u64::from_le_bytes(rsh_base::random_array::<8>(env));
    lo + r % span.saturating_add(1).max(1)
}

impl Distribution {
    pub(crate) fn sample(&self, env: &dyn Env) -> Duration {
        let us = match self {
            Distribution::Fixed(v) => *v,
            Distribution::Quantiles(q) => match q.len() {
                0 => 0,
                1 => q[0],
                n => {
                    let segs = u64::try_from(n - 1).unwrap_or(1);
                    let r = u64::from_le_bytes(rsh_base::random_array::<8>(env));
                    let i = usize::try_from(r % segs).unwrap_or(0);
                    let lo = q.get(i).copied().unwrap_or(0);
                    let hi = q.get(i + 1).copied().unwrap_or(lo);
                    uniform(env, lo, hi)
                }
            },
            Distribution::Histogram {
                from,
                buckets,
                total,
            } => {
                if *total == 0 {
                    *from
                } else {
                    let r = u64::from_le_bytes(rsh_base::random_array::<8>(env)) % total;
                    let mut acc = 0u64;
                    let mut lo = *from;
                    let mut pick = (*from, *from);
                    for &(upto, w) in buckets {
                        acc = acc.saturating_add(u64::from(w));
                        if r < acc {
                            pick = (lo, upto.saturating_sub(1).max(lo));
                            break;
                        }
                        lo = upto;
                    }
                    uniform(env, pick.0, pick.1)
                }
            }
        };
        Duration::from_micros(us)
    }
}

/// The whole compiled profile.
#[derive(Clone, Debug)]
pub(crate) struct CompiledProfile {
    pub vars: Vec<CompiledVar>,
    pub encoders: Vec<Encoder>,
    pub honeytokens: Vec<HoneytokenDecl>,
    pub layers: Vec<CompiledLayer>,
    pub routes: Vec<CompiledRoute>,
    pub flows: Vec<CompiledFlow>,
    pub packs: Vec<CompiledPack>,
    pub credentials: Vec<CompiledCredential>,
    pub latency: Vec<Distribution>,
    pub default_latency: Option<usize>,
    /// Name → (template, stateful vars).
    pub texts: IndexMap<String, (Template, Vec<VarId>)>,
    pub miss_fallback: Option<usize>,
    pub fact_refs: Vec<FactRef>,
    pub limits: Limits,
}

/// Calls `f` on every source used by a body.
pub(crate) fn walk_body(body: &CompiledBody, packs: &[CompiledPack], f: &mut dyn FnMut(&Source)) {
    match body {
        CompiledBody::Template(t) => t.walk(f),
        CompiledBody::Spliced { splices, .. } => {
            for (_, _, t) in splices {
                t.walk(f);
            }
        }
        CompiledBody::Seeded { pack, index } => {
            if let Some(s) = packs.get(*pack).and_then(|p| p.seeded.get(*index)) {
                walk_body(&s.body, packs, f);
            }
        }
        CompiledBody::Empty | CompiledBody::Static(_) => {}
    }
}

fn walk_headers(h: &[HeaderTemplate], f: &mut dyn FnMut(&Source)) {
    for h in h {
        match h {
            HeaderTemplate::Pair { value, .. } => value.walk(f),
            HeaderTemplate::Raw(t) => t.walk(f),
        }
    }
}

/// Calls `f` on every source used by a response.
pub(crate) fn walk_response(
    r: &CompiledResponse,
    packs: &[CompiledPack],
    f: &mut dyn FnMut(&Source),
) {
    match r {
        CompiledResponse::Http(h) => {
            h.status.walk(f);
            walk_headers(&h.headers, f);
            walk_body(&h.body, packs, f);
            if let FramingTemplate::Chunked { trailers, .. } = &h.framing {
                walk_headers(trailers, f);
            }
        }
        CompiledResponse::Raw(b) => walk_body(b, packs, f),
        CompiledResponse::Handler { .. } | CompiledResponse::Silent => {}
    }
}
