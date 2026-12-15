//! One HTTP connection: the per-request decision (profile answer, degraded answer or twin)
//! and the events of each request.
//!
//! Decision order for a request:
//!
//! 1. a session already handed to a twin stays on the twin (until the twin fails, the gate
//!    closes or the lease is revoked, after which the profile answers again);
//! 2. NTLM/Negotiate `Authorization` headers on HTTP/1 step the session's token exchange;
//! 3. the profile runtime answers (exact, parametric or class route);
//! 4. on a miss: the twin when the decoy has one and the session qualifies, else the
//!    degraded answer, else the connection closes without an answer.
//!
//! Every request yields one `rshoney.http` event with the response source annotated
//! (`exact`, `class`, `degraded`, `twin`), plus credential, anomaly and twin events.

use std::sync::Arc;

use bytes::Bytes;
use rsh_base::{AuthDecision, CapturedCredential, TokenExchange, TokenStep};
use rsh_core::AttackStage;
use rsh_core::event::{
    AnomalyDetail, Capture, CredentialAttempt as CoreCredential, Event, HeaderField, Http,
    HttpBody, HttpDetail, HttpRequest, HttpResponse, HttpTransaction, Payload, TwinDetail,
    TwinState, Url, UserAgent,
};
use rsh_fingerprint::{FingerprintKind, Material, Registry};
use rsh_profile::spec::{OutcomeKindSpec, StageSpec};
use rsh_profile::{
    Annotations, CredentialAttempt, HttpRequestView, Miss, Outcome, PlannedHeader, PlannedMessage,
    RequestContext, ResponsePlan, ResponseSource,
};
use rsh_recorder::{BodyMeta, BodyRole};
use rsh_twin::{ExploitStage, SessionFacts};

use super::HttpInstance;
use super::plan::{ParsedResponse, parse_response};
use super::relay::{self, Attached, History};
use crate::events::{Basis, annotate_response};
use crate::metrics::{DecoyCounter, Metrics};
use crate::services::SessionCtx;
use crate::shared::honeytokens::TokenRef;

/// Largest NTLM/Negotiate token accepted from a header.
const MAX_AUTH_TOKEN: usize = 64 * 1024;
/// Most header fields written to an event.
const MAX_EVENT_HEADERS: usize = 128;
/// Longest header value (in characters) written to an event.
const MAX_EVENT_VALUE: usize = 4096;
/// Most engine-captured credentials kept between two requests.
const MAX_PENDING_CREDENTIALS: usize = 16;

static FINGERPRINTS: std::sync::LazyLock<Registry> = std::sync::LazyLock::new(Registry::default);

/// One request, as the wire engine delivered it.
#[derive(Debug)]
pub struct ExchangeIn<'a> {
    /// The lossless request view.
    pub view: &'a HttpRequestView,
    /// The request as HTTP/1 bytes (exact wire bytes for HTTP/1; rebuilt for HTTP/2).
    pub raw: Bytes,
    /// Raw request head (HTTP/1), for JA4H.
    pub head_raw: Option<Bytes>,
    /// Whether the request came over HTTP/2.
    pub h2: bool,
    /// Whether the method is HEAD (no body in the answer).
    pub head_request: bool,
}

/// What to send back.
#[derive(Debug)]
pub enum Reply {
    /// A profile plan (exact, class or degraded).
    Profile(Box<ResponsePlan>),
    /// A twin's raw HTTP/1 answer.
    Twin {
        /// Response bytes.
        bytes: Bytes,
        /// Whether the connection must close after it (close-delimited answer).
        close: bool,
    },
    /// No answer: close the connection.
    Close,
}

#[derive(Default)]
struct State {
    stage: ExploitStage,
    honey_used: bool,
    history: History,
    twin: Option<Attached>,
    ntlm: Option<Box<dyn TokenExchange>>,
}

#[derive(Default)]
struct Pending {
    credentials: Vec<CapturedCredential>,
    h2_fingerprint: Option<String>,
}

/// Result of an NTLM/Negotiate step.
#[derive(Debug, Default)]
struct NtlmStep {
    /// (scheme as sent, header value to answer with).
    reply: Option<(String, String)>,
    credential: Option<(CapturedCredential, AuthDecision)>,
    failure: Option<String>,
}

/// The HTTP state of one connection.
pub struct HttpSession {
    inst: Arc<HttpInstance>,
    ctx: SessionCtx,
    state: tokio::sync::Mutex<State>,
    pending: parking_lot::Mutex<Pending>,
}

impl std::fmt::Debug for HttpSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpSession")
            .field("ctx", &self.ctx)
            .finish_non_exhaustive()
    }
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn capped(b: &[u8]) -> String {
    let s = String::from_utf8_lossy(b);
    if s.chars().count() <= MAX_EVENT_VALUE {
        s.into_owned()
    } else {
        s.chars().take(MAX_EVENT_VALUE).collect()
    }
}

fn header<'a>(headers: &'a [(Bytes, Bytes)], name: &str) -> Option<&'a Bytes> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name.as_bytes()))
        .map(|(_, v)| v)
}

fn stage_rank(s: ExploitStage) -> u8 {
    match s {
        ExploitStage::None => 0,
        ExploitStage::Detect => 1,
        ExploitStage::Trigger => 2,
        ExploitStage::PostExploitation => 3,
    }
}

fn exploit_stage(s: StageSpec) -> ExploitStage {
    match s {
        StageSpec::Detect => ExploitStage::Detect,
        StageSpec::Trigger => ExploitStage::Trigger,
        StageSpec::Outcome => ExploitStage::PostExploitation,
    }
}

fn attack_stage(s: StageSpec, outcome: OutcomeKindSpec) -> AttackStage {
    match s {
        StageSpec::Detect => AttackStage::Check,
        StageSpec::Trigger => AttackStage::Trigger,
        StageSpec::Outcome => match outcome {
            OutcomeKindSpec::CommandExecution | OutcomeKindSpec::Session => AttackStage::Execution,
            _ => AttackStage::PayloadDelivery,
        },
    }
}

fn basis_of(source: ResponseSource) -> Basis {
    match source {
        ResponseSource::Exact => Basis::Exact,
        ResponseSource::Class => Basis::Class,
        ResponseSource::Degraded => Basis::Degraded,
    }
}

/// Response facts for the event.
#[derive(Debug, Default)]
struct ResponseInfo {
    status: Option<u16>,
    bytes: u64,
    body_bytes: u64,
    headers: Vec<(Bytes, Bytes)>,
}

fn split_raw_header(raw: &Bytes) -> Option<(Bytes, Bytes)> {
    let line = raw
        .strip_suffix(b"\r\n")
        .or_else(|| raw.strip_suffix(b"\n"))
        .unwrap_or(raw);
    let colon = line.iter().position(|&b| b == b':')?;
    Some((
        Bytes::copy_from_slice(line.get(..colon)?),
        Bytes::copy_from_slice(line.get(colon.saturating_add(1)..)?.trim_ascii()),
    ))
}

fn info_from_parsed(p: Option<ParsedResponse>, total: usize) -> ResponseInfo {
    let bytes = u64::try_from(total).unwrap_or(u64::MAX);
    match p {
        Some(p) => ResponseInfo {
            status: Some(p.status),
            bytes,
            body_bytes: u64::try_from(p.body.len()).unwrap_or(u64::MAX),
            headers: p.headers,
        },
        None => ResponseInfo {
            bytes,
            ..ResponseInfo::default()
        },
    }
}

fn info_from_plan(plan: &ResponsePlan) -> Option<ResponseInfo> {
    match plan.message.as_ref()? {
        PlannedMessage::Http(m) => Some(ResponseInfo {
            status: m.status_code,
            bytes: u64::try_from(m.wire_bytes().len()).unwrap_or(u64::MAX),
            body_bytes: u64::try_from(m.body.len()).unwrap_or(u64::MAX),
            headers: m
                .headers
                .iter()
                .filter_map(|h| match h {
                    PlannedHeader::Pair { name, value, .. } => Some((name.clone(), value.clone())),
                    PlannedHeader::Raw(raw) => split_raw_header(raw),
                })
                .collect(),
        }),
        PlannedMessage::Raw(b) => Some(info_from_parsed(parse_response(b), b.len())),
    }
}

/// Replaces the value of the `WWW-Authenticate` header that carries `scheme` with `value`.
/// Returns whether a carrier header was found.
fn set_auth_header(plan: &mut ResponsePlan, scheme: &str, value: &str) -> bool {
    let Some(PlannedMessage::Http(m)) = plan.message.as_mut() else {
        return false;
    };
    let starts = |v: &[u8]| {
        v.trim_ascii_start()
            .get(..scheme.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(scheme.as_bytes()))
    };
    for h in &mut m.headers {
        match h {
            PlannedHeader::Pair { name, value: v, .. }
                if name.eq_ignore_ascii_case(b"www-authenticate") && starts(v) =>
            {
                *v = Bytes::copy_from_slice(value.as_bytes());
                return true;
            }
            PlannedHeader::Raw(raw) => {
                if let Some((name, v)) = split_raw_header(raw)
                    && name.eq_ignore_ascii_case(b"www-authenticate")
                    && starts(&v)
                {
                    let mut line = name.to_vec();
                    line.extend_from_slice(b": ");
                    line.extend_from_slice(value.as_bytes());
                    if raw.ends_with(b"\r\n") {
                        line.extend_from_slice(b"\r\n");
                    } else if raw.ends_with(b"\n") {
                        line.push(b'\n');
                    }
                    *raw = Bytes::from(line);
                    return true;
                }
            }
            PlannedHeader::Pair { .. } => {}
        }
    }
    false
}

fn same_secret(a: &CapturedCredential, b: &CapturedCredential) -> bool {
    a.username == b.username && a.secret == b.secret
}

fn is_accept(d: &AuthDecision) -> bool {
    matches!(d, AuthDecision::Accept { .. })
}

/// Whether a twin's answer is delimited by the connection closing.
pub fn close_delimited(bytes: &[u8], head_request: bool) -> bool {
    let Some(p) = parse_response(bytes) else {
        return true;
    };
    if p.headers.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case(b"connection") && v.trim_ascii().eq_ignore_ascii_case(b"close")
    }) {
        return true;
    }
    if head_request || p.status == 204 || p.status == 304 || (100..200).contains(&p.status) {
        return false;
    }
    let has = |name: &str| {
        p.headers
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case(name.as_bytes()))
    };
    !has("content-length") && !has("transfer-encoding")
}

impl HttpSession {
    /// The state of one connection.
    pub fn new(inst: Arc<HttpInstance>, ctx: SessionCtx) -> Self {
        Self {
            inst,
            ctx,
            state: tokio::sync::Mutex::new(State::default()),
            pending: parking_lot::Mutex::new(Pending::default()),
        }
    }

    /// A credential the wire engine found (Basic authorization).
    pub fn engine_credential(&self, credential: CapturedCredential) {
        let mut p = self.pending.lock();
        if p.credentials.len() < MAX_PENDING_CREDENTIALS {
            p.credentials.push(credential);
        }
    }

    /// The client's HTTP/2 fingerprint (Akamai format).
    pub fn set_h2_fingerprint(&self, fp: String) {
        self.pending.lock().h2_fingerprint = Some(fp);
    }

    /// Ends the session: detaches the twin, if any.
    pub async fn finish(&self) {
        let attached = self.state.lock().await.twin.take();
        if let Some(a) = attached {
            self.twin_event(&a, TwinState::Detached, Some("session ended".into()))
                .await;
        }
    }

    async fn twin_event(&self, a: &Attached, state: TwinState, reason: Option<String>) {
        let now = self.ctx.env.monotonic();
        let duration_ms = u64::try_from(now.saturating_sub(a.since).as_millis()).ok();
        let event = self.ctx.emitter.event(Payload::Twin(TwinDetail {
            id: Some(a.slot.lease.twin_id().to_string()),
            pool: Some(a.pool.clone()),
            state: Some(state),
            reason,
            duration_ms,
            ..TwinDetail::default()
        }));
        self.ctx.emitter.emit(event).await;
    }

    async fn anomaly(&self, code: &str, detail: String) {
        let event = self.ctx.emitter.event(Payload::Anomaly(AnomalyDetail {
            protocol: Some("http".into()),
            code: Some(code.into()),
            detail: Some(detail),
            ..AnomalyDetail::default()
        }));
        self.ctx.emitter.emit(event).await;
    }

    async fn store_body(&self, view: &HttpRequestView) -> Option<String> {
        if view.body.is_empty() || view.body.len() < self.inst.http.store_bodies_from {
            return None;
        }
        let mut meta = BodyMeta::new(BodyRole::Request);
        meta.label = Some("http-request-body".into());
        meta.media_type = header(&view.headers, "content-type").map(|v| capped(v));
        match self.ctx.recorder.store_body(meta, &view.body).await {
            Ok(entry) => Some(entry.sha256.to_hex()),
            Err(e) => {
                tracing::debug!(error = %e, "request body not stored");
                None
            }
        }
    }

    fn ntlm_step(&self, st: &mut State, view: &HttpRequestView) -> Option<NtlmStep> {
        let factory = self.inst.ntlm.as_ref()?;
        let value = header(&view.headers, "authorization")?;
        let auth = match rsh_proto_ntlm::parse_authorization(value, MAX_AUTH_TOKEN) {
            Ok(Some(a)) => a,
            Ok(None) => return None,
            Err(e) => {
                return Some(NtlmStep {
                    failure: Some(e.to_string()),
                    ..NtlmStep::default()
                });
            }
        };
        let conn = self.ctx.emitter.conn();
        let exchange = st
            .ntlm
            .get_or_insert_with(|| factory.start(auth.scheme.mechanism(), "http", &conn));
        let scheme = auth.scheme_text.clone();
        let mut out = NtlmStep::default();
        match exchange.step(&auth.token) {
            TokenStep::Continue(token) => {
                out.reply = Some((
                    scheme.clone(),
                    rsh_proto_ntlm::www_authenticate(&scheme, &token),
                ));
            }
            TokenStep::Complete {
                output,
                credential,
                decision,
                ..
            } => {
                if let Some(token) = output.filter(|t| !t.is_empty()) {
                    out.reply = Some((
                        scheme.clone(),
                        rsh_proto_ntlm::www_authenticate(&scheme, &token),
                    ));
                }
                out.credential = Some((credential, decision));
                st.ntlm = None;
            }
            TokenStep::Failed { output, reason } => {
                if let Some(token) = output.filter(|t| !t.is_empty()) {
                    out.reply = Some((
                        scheme.clone(),
                        rsh_proto_ntlm::www_authenticate(&scheme, &token),
                    ));
                }
                out.failure = Some(reason);
                st.ntlm = None;
            }
        }
        Some(out)
    }

    fn note_credentials<'a>(
        &self,
        st: &mut State,
        creds: impl Iterator<Item = (&'a CapturedCredential, &'a AuthDecision)>,
    ) {
        for (c, d) in creds {
            if is_accept(d) || self.inst.auth.is_honey_credential(c) {
                st.honey_used = true;
            }
        }
    }

    /// One `rshoney.honeytoken` event per token the answer planted.
    async fn honeytoken_events(&self, annotations: &Annotations) {
        let decoy = self.ctx.emitter.stamp().decoy_id.clone();
        let session = self.ctx.conn.session_id.clone();
        for t in &annotations.honeytokens {
            let detail = self.inst.honeytokens.emitted(
                &TokenRef {
                    decoy: &decoy,
                    profile: &self.inst.bundle_id,
                    pack: t.pack.as_deref(),
                    token: &t.token,
                    kind: &t.kind,
                },
                &session,
                &format!("route:{}", annotations.route_id),
            );
            let event = self.ctx.emitter.event(Payload::Honeytoken(detail));
            self.ctx.emitter.emit(event).await;
        }
    }

    fn note_stage(&self, st: &mut State, annotations: &Annotations) {
        if let Some(stage) = annotations.vuln.as_ref().and_then(|v| v.stage) {
            let s = exploit_stage(stage);
            if stage_rank(s) > stage_rank(st.stage) {
                st.stage = s;
            }
        }
    }

    /// Credential events: the profile's attempts, the engine's not already covered, and the
    /// NTLM exchange's.
    async fn credential_events(
        &self,
        st: &mut State,
        profile: &[CredentialAttempt],
        engine: Vec<CapturedCredential>,
        ntlm: Option<(CapturedCredential, AuthDecision)>,
    ) {
        let mut all: Vec<(CapturedCredential, AuthDecision)> = profile
            .iter()
            .map(|a| (a.credential.clone(), a.decision.clone()))
            .collect();
        for c in engine {
            if !all.iter().any(|(p, _)| same_secret(p, &c)) {
                let d = self.inst.auth.decide("http", &c);
                all.push((c, d));
            }
        }
        if let Some(n) = ntlm {
            all.push(n);
        }
        self.note_credentials(st, all.iter().map(|(c, d)| (c, d)));
        for (c, d) in &all {
            let mut credential = CoreCredential::from_captured("http", c, Some(d));
            credential.credential.honey_account = Some(
                c.username
                    .as_deref()
                    .is_some_and(|u| self.inst.auth.is_honey(u)),
            );
            let event = self.ctx.emitter.event(Payload::Credential(credential));
            self.ctx.emitter.emit(event).await;
        }
    }

    fn session_facts(&self, st: &State) -> SessionFacts {
        let conn = &self.ctx.conn;
        let watch = self
            .inst
            .twins
            .as_ref()
            .is_some_and(|t| t.watchlisted(self.ctx.actor.as_deref(), conn.peer.ip()));
        SessionFacts {
            session_id: conn.session_id.clone(),
            exploit_stage: st.stage,
            honey_credential_used: st.honey_used,
            actor_watchlisted: watch,
            source_class: None,
            exposure_class: Some(self.ctx.emitter.stamp().exposure.as_str().to_owned()),
        }
    }

    /// Tries to hand the session to a twin. `None` when the decoy has no twin.
    async fn try_twin(&self, st: &mut State, ex: &ExchangeIn<'_>) -> Option<Result<Bytes, String>> {
        let dt = self.inst.twin.as_ref()?;
        let manager = self.inst.twins.as_ref()?;
        if self.ctx.recorder.must_stop() {
            manager
                .gate()
                .recorder_failed("session recorder failed closed");
            return Some(Err("session recording failed".into()));
        }
        let facts = self.session_facts(st);
        let slot = match manager.acquire(dt, &facts).await {
            Ok(s) => s,
            Err(r) => {
                Metrics::inc(&self.ctx.metrics.twin_refused);
                return Some(Err(r.to_string()));
            }
        };
        let attached = Attached::new(slot, dt.pool.clone(), self.ctx.env.monotonic());
        self.twin_event(&attached, TwinState::Attached, None).await;
        let replayed = relay::replay(&attached, manager, &self.ctx, &st.history).await;
        let result = match replayed {
            Ok(_) => relay::relay(&attached, manager, &self.ctx, &ex.raw, ex.head_request).await,
            Err(e) => Err(e),
        };
        match result {
            Ok(bytes) => {
                Metrics::inc(&self.ctx.metrics.misses_twin);
                self.ctx
                    .metrics
                    .decoy(&self.ctx.conn.decoy_id, DecoyCounter::Twin);
                st.twin = Some(attached);
                Some(Ok(bytes))
            }
            Err(e) => {
                Metrics::inc(&self.ctx.metrics.twin_failures);
                self.twin_event(&attached, TwinState::Failed, Some(e.clone()))
                    .await;
                Some(Err(e))
            }
        }
    }

    /// Answers one request.
    pub async fn exchange(&self, ex: ExchangeIn<'_>) -> Reply {
        let metrics = &self.ctx.metrics;
        Metrics::inc(&metrics.requests);
        metrics.decoy(&self.ctx.conn.decoy_id, DecoyCounter::Request);
        let mut st = self.state.lock().await;
        let engine_creds = std::mem::take(&mut self.pending.lock().credentials);
        let body_ref = self.store_body(ex.view).await;
        let (max_requests, max_bytes) = self
            .inst
            .twins
            .as_ref()
            .map(|t| t.replay_budget())
            .unwrap_or((0, 0));

        // 1. A session on a twin stays there.
        if let Some(attached) = st.twin.as_ref()
            && let Some(manager) = self.inst.twins.as_ref()
        {
            match relay::relay(attached, manager, &self.ctx, &ex.raw, ex.head_request).await {
                Ok(bytes) => {
                    self.credential_events(&mut st, &[], engine_creds, None)
                        .await;
                    let info = info_from_parsed(parse_response(&bytes), bytes.len());
                    let event = self.http_event(
                        &ex,
                        Some(&info),
                        Some(Basis::Twin),
                        None,
                        None,
                        None,
                        body_ref.as_deref(),
                    );
                    self.ctx.emitter.emit(event).await;
                    st.history.push(ex.raw.clone(), max_requests, max_bytes);
                    let close = close_delimited(&bytes, ex.head_request);
                    return Reply::Twin { bytes, close };
                }
                Err(e) => {
                    Metrics::inc(&metrics.twin_failures);
                    if let Some(a) = st.twin.take() {
                        self.twin_event(&a, TwinState::Failed, Some(e)).await;
                    }
                }
            }
        }

        // 2. NTLM / Negotiate (HTTP/1).
        let ntlm = if ex.h2 {
            None
        } else {
            self.ntlm_step(&mut st, ex.view)
        };
        let (ntlm_reply, ntlm_cred) = match ntlm {
            Some(step) => {
                if let Some(f) = step.failure {
                    self.anomaly("ntlm_failed", f).await;
                }
                (step.reply, step.credential)
            }
            None => (None, None),
        };

        // 3. The profile.
        let conn = self.ctx.emitter.conn();
        let rctx = RequestContext {
            conn: &conn,
            actor: self.ctx.actor.as_deref(),
        };
        let outcome = self.inst.runtime.respond(ex.view, &rctx).await;
        let reply = match outcome {
            Outcome::Answer(mut plan) => {
                self.note_stage(&mut st, &plan.annotations);
                self.credential_events(
                    &mut st,
                    &plan.annotations.credentials,
                    engine_creds,
                    ntlm_cred,
                )
                .await;
                if let Some((scheme, value)) = &ntlm_reply
                    && !set_auth_header(&mut plan, scheme, value)
                {
                    self.anomaly(
                        "ntlm_no_carrier",
                        "the profile's answer has no WWW-Authenticate header for the challenge"
                            .into(),
                    )
                    .await;
                }
                let info = info_from_plan(&plan);
                let event = self.http_event(
                    &ex,
                    info.as_ref(),
                    Some(basis_of(plan.annotations.source)),
                    Some(&plan.annotations),
                    None,
                    None,
                    body_ref.as_deref(),
                );
                self.ctx.emitter.emit(event).await;
                self.honeytoken_events(&plan.annotations).await;
                Reply::Profile(Box::new(plan))
            }
            Outcome::Miss(miss) => {
                Metrics::inc(&metrics.misses);
                metrics.decoy(&self.ctx.conn.decoy_id, DecoyCounter::Miss);
                self.credential_events(&mut st, &miss.credentials, engine_creds, ntlm_cred)
                    .await;
                match self.try_twin(&mut st, &ex).await {
                    Some(Ok(bytes)) => {
                        let info = info_from_parsed(parse_response(&bytes), bytes.len());
                        let event = self.http_event(
                            &ex,
                            Some(&info),
                            Some(Basis::Twin),
                            None,
                            Some(&miss),
                            None,
                            body_ref.as_deref(),
                        );
                        self.ctx.emitter.emit(event).await;
                        let close = close_delimited(&bytes, ex.head_request);
                        Reply::Twin { bytes, close }
                    }
                    other => {
                        let refusal = other.and_then(Result::err);
                        match miss.degraded.clone() {
                            Some(mut plan) => {
                                Metrics::inc(&metrics.misses_degraded);
                                if let Some((scheme, value)) = &ntlm_reply {
                                    set_auth_header(&mut plan, scheme, value);
                                }
                                let info = info_from_plan(&plan);
                                let event = self.http_event(
                                    &ex,
                                    info.as_ref(),
                                    Some(Basis::Degraded),
                                    Some(&plan.annotations),
                                    Some(&miss),
                                    refusal.as_deref(),
                                    body_ref.as_deref(),
                                );
                                self.ctx.emitter.emit(event).await;
                                Reply::Profile(plan)
                            }
                            None => {
                                let event = self.http_event(
                                    &ex,
                                    None,
                                    None,
                                    None,
                                    Some(&miss),
                                    refusal.as_deref(),
                                    body_ref.as_deref(),
                                );
                                self.ctx.emitter.emit(event).await;
                                Reply::Close
                            }
                        }
                    }
                }
            }
        };
        st.history.push(ex.raw.clone(), max_requests, max_bytes);
        reply
    }

    #[allow(clippy::too_many_arguments)]
    fn http_event(
        &self,
        ex: &ExchangeIn<'_>,
        response: Option<&ResponseInfo>,
        basis: Option<Basis>,
        annotations: Option<&Annotations>,
        miss: Option<&Miss>,
        twin_refusal: Option<&str>,
        body_ref: Option<&str>,
    ) -> Event {
        let view = ex.view;
        let target = lossy(&view.target);
        let (path, query) = match target.split_once('?') {
            Some((p, q)) => (p.to_owned(), Some(q.to_owned())),
            None => (target.clone(), None),
        };
        let host = header(&view.headers, "host").map(|h| capped(h));
        let domain = host.as_deref().map(|h| {
            if h.starts_with('[') {
                h.split_once(']')
                    .map(|(a, _)| a.trim_start_matches('[').to_owned())
                    .unwrap_or_else(|| h.to_owned())
            } else {
                h.split(':').next().unwrap_or(h).to_owned()
            }
        });
        let version = if ex.h2 {
            "2".to_owned()
        } else {
            let v = lossy(&view.version);
            v.strip_prefix("HTTP/").map(str::to_owned).unwrap_or(v)
        };
        let request = HttpRequest {
            method: Some(capped(&view.method)),
            bytes: u64::try_from(ex.raw.len()).ok(),
            body: Some(HttpBody {
                bytes: Some(view.body_length),
                ..HttpBody::default()
            }),
            mime_type: header(&view.headers, "content-type").map(|v| capped(v)),
            referrer: header(&view.headers, "referer").map(|v| capped(v)),
            ..HttpRequest::default()
        };
        let response_block = response.map(|r| HttpResponse {
            status_code: r.status,
            bytes: Some(r.bytes),
            body: Some(HttpBody {
                bytes: Some(r.body_bytes),
                ..HttpBody::default()
            }),
            mime_type: header(&r.headers, "content-type").map(|v| capped(v)),
            ..HttpResponse::default()
        });
        let fields = |h: &[(Bytes, Bytes)]| {
            h.iter()
                .take(MAX_EVENT_HEADERS)
                .map(|(n, v)| HeaderField {
                    name: Some(capped(n)),
                    value: Some(capped(v)),
                    ..HeaderField::default()
                })
                .collect::<Vec<_>>()
        };
        let header_order = view
            .headers
            .iter()
            .take(MAX_EVENT_HEADERS)
            .map(|(n, _)| capped(n).to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join(",");
        let ja4h = ex.head_raw.as_ref().and_then(|raw| {
            FINGERPRINTS
                .fingerprints(&Material::HttpRequest {
                    bytes: raw.to_vec(),
                })
                .into_iter()
                .find(|f| f.kind == FingerprintKind::Ja4h)
                .map(|f| f.value)
        });
        let mut detail = HttpDetail {
            request_headers: Some(fields(&view.headers)),
            response_headers: response.map(|r| fields(&r.headers)),
            header_order: Some(header_order),
            ja4h,
            host: host.clone(),
            raw_target: Some(capped(&view.target)),
            ..HttpDetail::default()
        };
        if ex.h2
            && let Some(fp) = self.pending.lock().h2_fingerprint.clone()
        {
            detail
                .extra
                .insert("h2_fingerprint".into(), serde_json::Value::String(fp));
        }
        if !view.anomalies.is_empty() {
            detail.extra.insert(
                "anomalies".into(),
                serde_json::Value::from(view.anomalies.clone()),
            );
        }
        let payload = Payload::Http(HttpTransaction {
            http: Http {
                version: Some(version),
                request: Some(request),
                response: response_block,
                ..Http::default()
            },
            url: Some(Url {
                original: Some(capped(&view.target)),
                path: Some(path),
                query,
                domain,
                ..Url::default()
            }),
            user_agent: header(&view.headers, "user-agent").map(|ua| UserAgent {
                original: Some(capped(ua)),
                ..UserAgent::default()
            }),
            detail: Some(detail),
        });
        let mut event = self.ctx.emitter.transaction_event(payload);
        if let Some(b) = basis {
            annotate_response(&mut event, b, annotations.map(|a| a.route_id.as_str()));
        }
        if let Some(a) = annotations {
            let mut copy = a.clone();
            // Secrets travel in credential events only.
            copy.credentials.clear();
            if let Ok(v) = serde_json::to_value(&copy) {
                event.response_mut().extra.insert("annotations".into(), v);
            }
            if let Some(v) = &a.vuln {
                let attribution = event.attribution_mut();
                if !v.cves.is_empty() {
                    attribution.vuln = Some(v.cves.clone());
                }
                if let Some(stage) = v.stage {
                    attribution.stage = Some(Some(attack_stage(stage, v.outcome)));
                }
            }
        }
        if let Some(m) = miss {
            let reason = serde_json::to_value(&m.reason).unwrap_or(serde_json::Value::Null);
            event.response_mut().extra.insert(
                "miss".into(),
                serde_json::json!({
                    "reason": reason,
                    "layer": m.layer,
                    "near": m.near,
                }),
            );
        }
        if let Some(r) = twin_refusal {
            event.response_mut().extra.insert(
                "twin_refused".into(),
                serde_json::Value::String(r.to_owned()),
            );
        }
        if let Some(sha) = body_ref {
            event
                .rshoney
                .capture
                .get_or_insert_with(Capture::default)
                .request_body_sha256 = Some(sha.to_owned());
        }
        event
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_delimited_answers() {
        assert!(close_delimited(b"HTTP/1.1 200 OK\r\n\r\nbody", false));
        assert!(!close_delimited(
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody",
            false
        ));
        assert!(close_delimited(
            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 4\r\n\r\nbody",
            false
        ));
        assert!(!close_delimited(b"HTTP/1.1 204 No Content\r\n\r\n", false));
        assert!(!close_delimited(b"HTTP/1.1 200 OK\r\n\r\n", true));
    }
}
