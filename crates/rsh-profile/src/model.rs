//! Compiled (validated, resolved) form of a profile.

use std::time::Duration;

use bytes::Bytes;
use indexmap::IndexMap;
use rsh_base::Env;
use serde::{Deserialize, Serialize};

use crate::coding::Coding;
use crate::cond::{BytesMatcher, Cond, PathPattern, Range};
use crate::error::Location;
use crate::generators::Gen;
use crate::plan::TimingPlan;
use crate::plan::{ConnectionDisposition, LineEnding};
use crate::spec::{
    CanonicalSpec, CountScopeSpec, DigestAuthAlgorithmSpec, DigestNonceSpec, DigestQopSpec,
    FieldSourceSpec, FlowScopeSpec, InterimPhaseSpec, NonceCountSpec, PackSpec, SplitDomainSpec,
    StageSpec, TokenMechanismSpec, ValueScope,
};
use crate::state::FlowValue;
use crate::template::{Encoder, FactPath, Source, Template, VarId};

/// Runtime limits. Every value bounds memory or time spent on one request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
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
    /// Times an answer is recomputed when a flow it changes was changed concurrently.
    pub max_state_retries: u32,
    /// Multi-leg authentications (NTLM, Negotiate) kept in progress at once; the oldest is
    /// dropped beyond this.
    pub max_auth_exchanges: usize,
    /// Largest decoded authentication token or Digest header considered.
    pub max_auth_token_bytes: usize,
    /// Most flow events, honeytokens and state mutations taken from one handler answer
    /// (each).
    pub max_handler_effects: usize,
    /// Most variables a handler keeps per scope (session, actor).
    pub max_handler_state_keys: usize,
    /// Largest serialised handler state per scope.
    pub max_handler_state_bytes: usize,
    /// Bytes of requests an engine holds for one connection until their events are handed
    /// over: request views, raw heads and body bytes together. The runtime itself does not
    /// read it: the farm's HTTP service applies it.
    pub max_session_held_bytes: usize,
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
            max_state_retries: 4,
            max_auth_exchanges: 4096,
            max_auth_token_bytes: 16 * 1024,
            max_handler_effects: 64,
            max_handler_state_keys: 256,
            max_handler_state_bytes: 64 * 1024,
            max_session_held_bytes: 8 * 1024 * 1024,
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
    /// What the captured instance had (`VariableSpec::reference`).
    pub reference: Option<Vec<u8>>,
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
    /// Rewrites of the answers of the layers behind this one.
    pub wraps: Vec<CompiledWrap>,
}

/// A compiled [`crate::spec::LayerWrapSpec`].
#[derive(Clone, Debug)]
pub(crate) struct CompiledWrap {
    pub when: Option<Cond>,
    pub status: Option<Range>,
    /// Lower-case names.
    pub remove: Vec<Vec<u8>>,
    pub set: Vec<HeaderTemplate>,
    pub prepend: Vec<HeaderTemplate>,
    pub append: Vec<HeaderTemplate>,
    /// Stateful variables its templates read, dependencies first.
    pub stateful_vars: Vec<VarId>,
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
    /// Exact key whose target is rendered from the decoy's facts at instantiation, or per
    /// request when it reads the local address (`per_connection`).
    ExactRendered {
        method: Vec<u8>,
        target: Template,
        per_connection: bool,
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
    /// A body of which the request names the part to serve.
    Sliced {
        inner: Box<CompiledBody>,
        /// Lower case.
        header: Vec<u8>,
        unit: String,
    },
    /// A body rendered, then content-coded.
    Encoded {
        inner: Box<CompiledBody>,
        coding: Coding,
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
        tail: Vec<usize>,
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
    /// The request forms it answers; empty: any.
    pub forms: Vec<crate::form::FormSpec>,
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
    /// Interim responses preceding its answers (`interim/*.yaml`), in declaration order.
    pub interim: Vec<CompiledInterim>,
}

/// An interim (1xx) response of a route.
#[derive(Clone, Debug)]
pub(crate) struct CompiledInterim {
    pub when: Option<Cond>,
    pub phase: InterimPhaseSpec,
    pub status: Template,
    pub headers: Vec<HeaderTemplate>,
    pub line_ending: LineEnding,
    pub latency: Option<usize>,
    /// Stateful variables its templates read, dependencies first (for rendering on the head).
    pub stateful_vars: Vec<VarId>,
}

impl CompiledInterim {
    pub(crate) fn walk(&self, f: &mut dyn FnMut(&Source)) {
        self.status.walk(f);
        walk_headers(&self.headers, f);
    }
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
    pub scheme: Option<CompiledScheme>,
    /// Reads only the request head (its sources and `when` ignore the body).
    pub head_only: bool,
    /// Mechanism of the external verdicts it takes (`crate::RequestExtras`); `None` for
    /// Digest extractors.
    pub verdict_mechanism: Option<String>,
}

/// A challenge–response scheme.
#[derive(Clone, Debug)]
pub(crate) enum CompiledScheme {
    TokenExchange {
        mechanism: TokenMechanismSpec,
        /// Lower-case.
        scheme: Vec<u8>,
        /// Lower-case.
        header: Vec<u8>,
        service: String,
    },
    Digest {
        realm: Template,
        /// Lower-case.
        scheme: Vec<u8>,
        /// Lower-case.
        header: Vec<u8>,
        algorithms: Vec<DigestAuthAlgorithmSpec>,
        nonce: DigestNonceSpec,
        service: String,
        /// Accepted quality-of-protection forms.
        qop: Vec<DigestQopSpec>,
        nonce_count: Option<NonceCountSpec>,
    },
    /// Takes an external verdict ([`CompiledCredential::verdict_mechanism`]).
    External,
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
    /// First byte, per-chunk pause and last-byte pause.
    Split {
        first: Box<Distribution>,
        per_chunk: Option<Box<Distribution>>,
        last: Option<Box<Distribution>>,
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
    /// The split timing of an answer with `chunks` body chunks (0 when not chunked), with
    /// `first_byte` already drawn; `None` unless this is a split distribution.
    pub(crate) fn sample_timing(
        &self,
        env: &dyn Env,
        first_byte: Duration,
        chunks: usize,
    ) -> Option<TimingPlan> {
        let Distribution::Split {
            per_chunk, last, ..
        } = self
        else {
            return None;
        };
        let chunk_gaps = match per_chunk {
            Some(d) => (1..chunks).map(|_| d.sample(env)).collect(),
            None => Vec::new(),
        };
        Some(TimingPlan {
            first_byte,
            chunk_gaps,
            last_byte: last.as_ref().map_or(Duration::ZERO, |d| d.sample(env)),
        })
    }

    pub(crate) fn sample(&self, env: &dyn Env) -> Duration {
        let us = match self {
            Distribution::Split { first, .. } => return first.sample(env),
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
    /// Class names, in the order of `latency`.
    pub latency_names: Vec<String>,
    pub default_latency: Option<usize>,
    /// Name → (template, stateful vars).
    pub texts: IndexMap<String, (Template, Vec<VarId>)>,
    pub miss_fallback: Option<usize>,
    pub miss_tls_fallback: Option<usize>,
    pub head_as_get: bool,
    pub canonical: CanonicalSpec,
    pub fact_refs: Vec<FactRef>,
    pub limits: Limits,
    /// Scopes some `request_count` condition reads.
    pub count_scopes: Vec<CountScopeSpec>,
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
        CompiledBody::Sliced { inner, .. } | CompiledBody::Encoded { inner, .. } => {
            walk_body(inner, packs, f);
        }
        CompiledBody::Empty | CompiledBody::Static(_) => {}
    }
}

pub(crate) fn walk_headers(h: &[HeaderTemplate], f: &mut dyn FnMut(&Source)) {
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
