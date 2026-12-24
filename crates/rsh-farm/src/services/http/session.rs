//! One HTTP connection: the per-request decision (profile answer, degraded answer or twin)
//! and the events of each request.
//!
//! Decision order for a request:
//!
//! 1. a session already handed to a twin stays on the twin (until the twin fails, the gate
//!    closes or the lease is revoked, after which the profile answers again);
//! 2. NTLM/Negotiate `Authorization` headers on HTTP/1 step the session's token exchange,
//!    when the profile declares no `token_exchange` extractor of its own (with one, the
//!    runtime steps the exchange itself through the NTLM factory it was given, on HTTP/1
//!    and HTTP/2 alike, and step 2 is skipped);
//! 3. the profile runtime answers (exact, parametric or class route), its NTLM-mechanism
//!    extractors taking the verdict of the exchange step 2 completed ([`super::verdict`]);
//! 4. on a miss: the twin when the decoy has one and the session qualifies, else the
//!    degraded answer, else the connection closes without an answer.
//!
//! A request with a body is checked on its head first ([`HttpSession::before_body`],
//! `Runtime::check_head`): the runtime counts it and steps the extractors that read only the
//! head, and answers at once when the route says so (`before_body`); otherwise the check is
//! kept under the request's key (HTTP/1 exchange index, HTTP/2 stream id) and the complete
//! request is answered with `Runtime::respond_after_head`, which does not count it again.
//!
//! Every request yields one `rshoney.http` event with the response source annotated
//! (`exact`, `class`, `degraded`, `twin`), plus credential, anomaly and twin events.
//! Credentials the wire engines extract (Basic, Digest) are kept under the request's key
//! until its answer: reported with it unless the profile reported the same proof (same user,
//! scheme and response for a challenge–response). For a request answered on its head, they
//! arrive after the answer and are reported at the next request or at the end of the
//! session.
//!
//! A request read from a client that could no longer be answered ([`HttpSession::unanswered`])
//! is never shown to the profile or a twin: nothing is executed for it. At the end of the
//! session it yields its `rshoney.http` event, marked `answered: false`, and its credential
//! events, without a decision: those of its authorization and URL fields, and those in the
//! fields where the profile reads a login, whatever route it was for. A request the HTTP/2
//! engine answers itself is recorded the same way, marked `answered: true`, `cause: policy`,
//! with the status sent. Those the engine resets without handing them over are only counted
//! (`streams_refused`).

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use rsh_base::{AuthDecision, CapturedCredential, CapturedSecret, TokenExchange, TokenStep};
use rsh_core::AttackStage;
use rsh_core::event::{
    AnomalyDetail, CredentialAttempt as CoreCredential, Event, HeaderField, Http, HttpBody,
    HttpDetail, HttpRequest, HttpResponse, HttpTransaction, Payload, TwinDetail, TwinState, Url,
    UserAgent,
};
use rsh_fingerprint::{FingerprintKind, Material, Registry};
use rsh_http::RawBytes;
use rsh_http2::Violation;
use rsh_profile::spec::{
    AuthFailureSpec, FieldSourceSpec, OutcomeKindSpec, SplitDomainSpec, StageSpec,
};
use rsh_profile::{
    Annotations, AuthVerdict, CredentialAttempt, Framing, HeadCheck, HeadOutcome, HttpRequestView,
    Limits, Miss, Outcome, PlannedHeader, PlannedMessage, RequestContext, RequestExtras,
    ResponsePlan, ResponseSource,
};
use rsh_recorder::{BodyMeta, BodyRole};
use rsh_twin::{ExploitStage, SessionFacts};
use tokio_util::sync::CancellationToken;

use super::HttpInstance;
use super::held::{self, Budget, Held};
use super::plan::{TwinAnswer, head_fields, read_response};
use super::publish::{Body, Job, Publisher, RequestJob, not_kept};
use super::relay::{self, Attached, History};
use crate::events::{Basis, annotate_response};
use crate::metrics::{DecoyCounter, Metrics};
use crate::services::SessionCtx;
use crate::shared::access;
use crate::shared::honeytokens::TokenRef;
use crate::shared::redact::{Presented, percent_decode, percent_decode_bytes, url_passwords};
use crate::shared::state::{HandlerBounds, observing_reads};

/// Largest NTLM/Negotiate token accepted from a header.
const MAX_AUTH_TOKEN: usize = 64 * 1024;
/// Most header fields written to an event.
const MAX_EVENT_HEADERS: usize = 128;
/// Longest header value (in characters) written to an event.
const MAX_EVENT_VALUE: usize = 4096;
/// Most engine-captured credentials kept until their request is answered.
const MAX_PENDING_CREDENTIALS: usize = 16;
/// Most head checks kept until their request's body is read (HTTP/2 streams run
/// concurrently; the oldest is dropped beyond this).
const MAX_PENDING_HEADS: usize = 128;
/// Most requests answered on their head whose late credentials are still awaited.
const MAX_EARLY: usize = 8;
/// Most requests of a departed client reported; how many more there were is said.
const MAX_UNANSWERED: usize = 256;
/// Most HTTP/2 uploads announced on their head and not yet handed over, per connection.
const MAX_OPEN_UPLOADS: usize = 256;
/// Most stream ids remembered as reset by the client or by the engine.
const MAX_ENDED_STREAMS: usize = 1024;
/// Most CONNECT tunnels cut short whose bytes are still to be noted.
const MAX_ABANDONED_TUNNELS: usize = 64;
/// Most bytes of one trailer value held.
const MAX_TRAILER_VALUE: usize = 8 * 1024;

static FINGERPRINTS: std::sync::LazyLock<Registry> = std::sync::LazyLock::new(Registry::default);

/// One request, as the wire engine delivered it.
#[derive(Debug)]
pub struct ExchangeIn<'a> {
    /// The request's key on its connection: the HTTP/1 exchange index, the HTTP/2 stream id.
    pub key: u64,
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
    /// The body was already recorded as it streamed (HTTP/2 uploads and tunnels): what is
    /// left to do with it. `None`: the session stores the view's body.
    pub streamed_body: Option<parking_lot::Mutex<Body>>,
    /// `raw` is not the whole request: its body was not read, or more was sent than was
    /// held.
    pub cut: bool,
    /// The trailer fields of an HTTP/2 request. `raw`, its HTTP/1.1 form, has none.
    pub trailers: Vec<(Bytes, Bytes)>,
    /// Trailer fields past those kept.
    pub trailers_omitted: u64,
    /// The request's answer may be preceded by interim (1xx) answers written apart from its
    /// plan. `false` for an HTTP/2 request without a body, whose engine takes only a plan.
    pub interim_writable: bool,
    /// Set once the request's event is handed over for publication.
    pub done: AtomicBool,
}

impl<'a> ExchangeIn<'a> {
    /// A request whose body (if any) the session stores itself.
    pub fn new(key: u64, view: &'a HttpRequestView, raw: Bytes, h2: bool) -> Self {
        Self {
            key,
            view,
            raw,
            head_raw: None,
            h2,
            head_request: view.method.eq_ignore_ascii_case(b"HEAD"),
            streamed_body: None,
            cut: false,
            trailers: Vec::new(),
            trailers_omitted: 0,
            interim_writable: true,
            done: AtomicBool::new(false),
        }
    }
}

/// Whether the request's head announces a body.
pub(super) fn declares_body(view: &HttpRequestView) -> bool {
    view.headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case(b"transfer-encoding")
            || name.eq_ignore_ascii_case(b"content-length") && value.trim_ascii() != b"0"
    })
}

/// Where a profile reads a login, for the requests it is never shown.
#[derive(Clone, Debug)]
pub(crate) struct LoginField {
    pub mechanism: String,
    pub username: Option<FieldSourceSpec>,
    pub password: FieldSourceSpec,
    pub domain: Option<FieldSourceSpec>,
    pub split_domain: SplitDomainSpec,
}

/// A request that was never put to the handler: its client could no longer be answered, or
/// the engine answered it itself.
#[derive(Debug)]
pub struct Unanswered {
    /// The request's key on its connection.
    pub key: u64,
    pub view: HttpRequestView,
    /// The request's bytes as they arrived.
    pub raw: Bytes,
    pub head_raw: Option<Bytes>,
    /// Whether it came over HTTP/2.
    pub h2: bool,
    /// As [`ExchangeIn::cut`].
    pub cut: bool,
    /// Why the handler was not asked about it, or did not finish with it.
    pub cause: &'static str,
    /// Whether an answer was written all the same (the connection policy's own).
    pub answered: bool,
    /// The status of that answer, when the HTTP/2 engine wrote it and said which.
    pub status: Option<u16>,
    /// The request metrics have it already.
    pub counted: bool,
    /// Its credential events were published.
    pub judged: bool,
    /// The credentials the wire engine found in it.
    pub credentials: Vec<CapturedCredential>,
    /// What is left of a body that was recorded as it streamed.
    pub body: Option<Body>,
    /// As [`ExchangeIn::trailers`].
    pub trailers: Vec<(Bytes, Bytes)>,
    /// As [`ExchangeIn::trailers_omitted`].
    pub trailers_omitted: u64,
}

/// What to do with a request whose head is complete ([`HttpSession::before_body`]).
#[derive(Debug)]
pub enum HeadReply {
    /// Answer now, before the body; the body's fate.
    Early(Box<ResponsePlan>, rsh_profile::spec::BodyFate),
    /// Write these interim responses (`before: body` entries, such as `100 Continue`), then
    /// read the body and call [`HttpSession::exchange`].
    Read(Vec<rsh_profile::InterimResponse>),
}

/// What to send back.
#[derive(Debug)]
pub enum Reply {
    /// A profile plan (exact, class or degraded).
    Profile(Box<ResponsePlan>),
    /// A twin's HTTP/1 answer (its bytes, and whether the connection must close after it).
    Twin(Box<TwinAnswer>),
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
    /// Credential events published so far: a request that adds to it holds a credential.
    reported: u64,
    /// The key of the request whose handler replied without a response, its state changes
    /// saved all the same.
    handler_state_kept: Option<u64>,
}

#[derive(Default)]
struct Pending {
    /// Engine credentials by request key.
    credentials: Vec<(u64, CapturedCredential)>,
    /// Head checks awaiting their request's body, by request key.
    heads: VecDeque<(u64, HeadCheck)>,
    /// Requests answered on their head: their key and the credentials the profile reported,
    /// for the engine's credentials that arrive after the answer.
    early: VecDeque<(u64, Vec<CapturedCredential>)>,
    /// Requests of a departed client, reported when the session ends.
    unanswered: Vec<Unanswered>,
    /// Those past [`MAX_UNANSWERED`], or past the session's byte budget.
    unanswered_dropped: u64,
    /// What the requests in `unanswered` are charged.
    unanswered_held: Option<Held>,
    h2_fingerprint: Option<String>,
    /// HTTP/2 uploads announced on their head and not yet handed over: recorded if their
    /// stream ends first.
    open: VecDeque<OpenUpload>,
    /// Streams the client reset.
    client_resets: VecDeque<u64>,
    /// Streams the engine reset for a violation.
    violated: VecDeque<u64>,
    /// HTTP/2 requests of the client the session has seen.
    h2_seen: u64,
    /// Those the engine counted and the session never saw.
    h2_unseen: u64,
    /// Protocol violations that cost a stream (reset, or the connection ended), by kind. The
    /// engine hands over nothing of a request it drops like that.
    h2_cost: BTreeMap<Violation, u64>,
    /// CONNECT tunnels cut short, their bytes still to be noted.
    tunnels: Vec<(u64, Vec<u8>, Collected)>,
}

/// An HTTP/2 upload announced on its head.
#[derive(Debug)]
struct OpenUpload {
    key: u64,
    /// `None`: the session's byte budget had no room for it. It is counted if it is never
    /// handed over.
    view: Option<HttpRequestView>,
    /// What the view and the request rebuilt from it are charged.
    _held: Held,
}

/// Result of an NTLM/Negotiate step.
#[derive(Debug, Default)]
struct NtlmStep {
    /// (scheme as sent, header value to answer with).
    reply: Option<(String, String)>,
    credential: Option<(CapturedCredential, AuthDecision)>,
    failure: Option<String>,
    /// The server's next token, while the exchange goes on.
    challenge: Option<Vec<u8>>,
}

/// A request body being read as it streams ([`HttpSession::stream_body`]). It lives outside
/// the future that reads it, so that a stream reset, which drops that future, loses nothing of
/// what had arrived.
#[derive(Debug, Default)]
pub struct Collected {
    kept: bytes::BytesMut,
    received: u64,
    complete: bool,
    writer: Option<rsh_recorder::BodyWriter>,
    failed: Option<&'static str>,
    /// A write was under way: what the object holds may not be what was hashed.
    writing: bool,
    trailers: Vec<(Bytes, Bytes)>,
    trailers_omitted: u64,
    /// What `kept` and its copy in the rebuilt request are charged.
    held: Option<Held>,
    /// The session's byte budget ran out: `kept` takes nothing more.
    short: bool,
}

impl Collected {
    /// Whether the client ended the stream.
    pub fn complete(&self) -> bool {
        self.complete
    }

    /// Takes what the kept bytes are charged, so that it outlives [`Collected::finish`].
    pub(super) fn take_held(&mut self) -> Option<Held> {
        self.held.take()
    }

    /// What is left to do with the body. `threshold` is `http.store_bodies_from`.
    pub fn finish(self, threshold: usize) -> StreamedBody {
        let threshold = u64::try_from(threshold.max(1)).unwrap_or(u64::MAX);
        let kept_len = u64::try_from(self.kept.len()).unwrap_or(u64::MAX);
        let in_kept = self.failed.is_none()
            && self.writer.is_none()
            && !self.writing
            && self.received == kept_len;
        let body = match (self.writer, self.failed) {
            // Cut in the middle of a write: the object is not committed.
            _ if self.writing => Body::Lost("stopped"),
            (_, Some(why)) => Body::Lost(why),
            // Also below it when the byte budget cut what is kept: the object has it whole.
            (Some(w), None) if self.received >= threshold || self.short => {
                Body::Streamed(Box::new(w))
            }
            // Below the threshold: dropping the writer discards what it wrote.
            (Some(_), None) => Body::None,
            // Cut while the writer was being opened.
            (None, None) if !in_kept && self.received >= threshold => Body::Lost("stopped"),
            (None, None) => Body::None,
        };
        StreamedBody {
            kept: self.kept.freeze(),
            received: self.received,
            complete: self.complete,
            body,
            in_kept,
            trailers: self.trailers,
            trailers_omitted: self.trailers_omitted,
        }
    }
}

/// A request body read as it streamed ([`HttpSession::stream_body`]).
#[derive(Debug, Default)]
pub struct StreamedBody {
    /// The first bytes, up to the limit given.
    pub kept: Bytes,
    /// Every byte received.
    pub received: u64,
    /// The client ended the stream (`false`: reset, or the connection ended first).
    pub complete: bool,
    /// What is left to do with the body: commit what was written, or say why nothing was.
    pub body: Body,
    /// Every byte is in `kept` and nothing was stored: the session stores it with the
    /// request.
    pub in_kept: bool,
    /// The trailer fields, in wire order.
    pub trailers: Vec<(Bytes, Bytes)>,
    /// Trailer fields past those kept.
    pub trailers_omitted: u64,
}

/// Records an HTTP/2 upload whose handling stops before its request is handed over: its
/// future is dropped when the client resets the stream or the connection ends.
pub struct UploadGuard<'a> {
    session: &'a HttpSession,
    key: u64,
    /// The body read so far.
    pub collected: Collected,
    /// Why nothing will be asked about it, when the stream itself does not say.
    pub cause: Option<&'static str>,
    armed: bool,
}

impl UploadGuard<'_> {
    /// The request has been handed over: nothing is recorded here any more.
    pub fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for UploadGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let collected = std::mem::take(&mut self.collected);
            self.session
                .upload_abandoned(self.key, collected, self.cause);
        }
    }
}

/// Keeps what a CONNECT tunnel carried when its stream ends before the handler does.
pub struct TunnelGuard<'a> {
    session: &'a HttpSession,
    key: u64,
    authority: Vec<u8>,
    /// What the client sent into the tunnel so far.
    pub collected: Collected,
    armed: bool,
}

impl TunnelGuard<'_> {
    /// The tunnel ran to its end: the caller notes it.
    pub fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TunnelGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let collected = std::mem::take(&mut self.collected);
        let mut p = self.session.pending.lock();
        if p.tunnels.len() < MAX_ABANDONED_TUNNELS {
            p.tunnels
                .push((self.key, std::mem::take(&mut self.authority), collected));
        }
    }
}

/// Records an exchange whose handling stops before its event is handed over: the future
/// that handles it is dropped when the session is cancelled or its stream reset.
struct CutShort<'a, 'e> {
    session: &'a HttpSession,
    ex: &'a ExchangeIn<'e>,
    /// The engine's credentials for the request, once taken.
    engine: Vec<CapturedCredential>,
    /// Its credential events are being published.
    judged: bool,
}

impl<'a, 'e> CutShort<'a, 'e> {
    fn new(session: &'a HttpSession, ex: &'a ExchangeIn<'e>) -> Self {
        Self {
            session,
            ex,
            engine: Vec::new(),
            judged: false,
        }
    }
}

impl Drop for CutShort<'_, '_> {
    fn drop(&mut self) {
        let ex = self.ex;
        if ex.done.load(Ordering::Acquire) {
            return;
        }
        let cause = if ex.h2 {
            self.session.stream_cause(ex.key)
        } else {
            "cancelled"
        };
        self.session.unanswered(Unanswered {
            key: ex.key,
            view: ex.view.clone(),
            raw: ex.raw.clone(),
            head_raw: ex.head_raw.clone(),
            h2: ex.h2,
            cut: ex.cut,
            cause,
            answered: false,
            status: None,
            counted: true,
            judged: self.judged,
            credentials: std::mem::take(&mut self.engine),
            body: ex
                .streamed_body
                .as_ref()
                .map(|b| std::mem::take(&mut *b.lock())),
            trailers: ex.trailers.clone(),
            trailers_omitted: ex.trailers_omitted,
        });
    }
}

/// The HTTP state of one connection.
pub struct HttpSession {
    inst: Arc<HttpInstance>,
    ctx: SessionCtx,
    state: tokio::sync::Mutex<State>,
    /// Stores and publishes behind the answers.
    publisher: Publisher,
    pending: parking_lot::Mutex<Pending>,
    /// The bytes of requests held until their events are handed over.
    budget: Arc<Budget>,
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
    crate::shared::text::cap(&String::from_utf8_lossy(b), MAX_EVENT_VALUE)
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

fn info_from_twin(a: &TwinAnswer) -> ResponseInfo {
    ResponseInfo {
        status: a.status(),
        bytes: u64::try_from(a.bytes.len()).unwrap_or(u64::MAX),
        body_bytes: a
            .body_len()
            .map(|n| u64::try_from(n).unwrap_or(u64::MAX))
            .unwrap_or_default(),
        headers: a.head.as_ref().map(head_fields).unwrap_or_default(),
    }
}

/// Says in the request's event that the answer's interim responses were not sent: an
/// HTTP/2 request without a body, whose engine takes only a plan.
fn note_interim_not_sent(event: &mut Event, ex: &ExchangeIn<'_>, plan: &ResponsePlan) {
    if !ex.interim_writable && !plan.interim.is_empty() {
        event
            .response_mut()
            .extra
            .insert("interim_not_sent".into(), plan.interim.len().into());
    }
}

fn info_from_plan(plan: &ResponsePlan) -> Option<ResponseInfo> {
    match plan.message.as_ref()? {
        PlannedMessage::Http(m) => Some(ResponseInfo {
            status: m.status_code,
            bytes: u64::try_from(m.wire_bytes().len()).unwrap_or(u64::MAX),
            // What is sent: nothing for a `HEAD` or a status without a body.
            body_bytes: if m.framing == Framing::NoBody {
                0
            } else {
                u64::try_from(m.body.len()).unwrap_or(u64::MAX)
            },
            headers: m
                .headers
                .iter()
                .filter_map(|h| match h {
                    PlannedHeader::Pair { name, value, .. } => Some((name.clone(), value.clone())),
                    PlannedHeader::Raw(raw) => split_raw_header(raw),
                })
                .collect(),
        }),
        PlannedMessage::Raw(b) => {
            let bytes = u64::try_from(b.len()).unwrap_or(u64::MAX);
            Some(match read_response(b, false) {
                Some(p) => ResponseInfo {
                    status: p.head.status_code,
                    bytes,
                    body_bytes: u64::try_from(p.body.data.len()).unwrap_or(u64::MAX),
                    headers: head_fields(&p.head),
                },
                None => ResponseInfo {
                    bytes,
                    ..ResponseInfo::default()
                },
            })
        }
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

/// The value `source` reads in a request.
fn field_value(view: &HttpRequestView, source: &FieldSourceSpec) -> Option<Vec<u8>> {
    // `a=1&b=2`, decoded.
    let pair = |text: &[u8], name: &str| {
        text.split(|&b| b == b'&').find_map(|piece| {
            let at = piece.iter().position(|&b| b == b'=')?;
            let (key, value) = piece.split_at_checked(at)?;
            (percent_decode_bytes(key, true) == name.as_bytes())
                .then(|| percent_decode_bytes(value.get(1..).unwrap_or_default(), true))
        })
    };
    match source {
        FieldSourceSpec::Form(name) => {
            let form = header(&view.headers, "content-type").is_none_or(|v| {
                String::from_utf8_lossy(v)
                    .to_ascii_lowercase()
                    .contains("x-www-form-urlencoded")
            });
            form.then(|| pair(&view.body, name)).flatten()
        }
        FieldSourceSpec::Query(name) => {
            let target: &[u8] = &view.target;
            let query = target.splitn(2, |&b| b == b'?').nth(1)?;
            pair(query.split(|&b| b == b'#').next().unwrap_or_default(), name)
        }
        FieldSourceSpec::Header(name) => header(&view.headers, name).map(|v| v.to_vec()),
        FieldSourceSpec::Cookie(name) => header(&view.headers, "cookie")?
            .split(|&b| b == b';')
            .find_map(|piece| {
                let piece = piece.trim_ascii();
                let at = piece.iter().position(|&b| b == b'=')?;
                let (key, value) = piece.split_at_checked(at)?;
                (key == name.as_bytes()).then(|| value.get(1..).unwrap_or_default().to_vec())
            }),
        FieldSourceSpec::Json(name) => {
            match serde_json::from_slice::<serde_json::Value>(&view.body) {
                Ok(body) => match body.get(name)? {
                    serde_json::Value::String(v) => Some(v.as_bytes().to_vec()),
                    // A password of digits sent as a number is a password.
                    serde_json::Value::Number(v) => Some(v.to_string().into_bytes()),
                    _ => None,
                },
                // A body that did not come whole: the field, as far as it came.
                Err(e) if e.is_eof() => cut_json_value(&view.body, name),
                Err(_) => None,
            }
        }
        // The engine reads the `Basic` field.
        FieldSourceSpec::BasicUsername | FieldSourceSpec::BasicPassword => None,
    }
}

/// The value of `"name":` in a JSON text that stops short: a string (all that came of it when
/// its end did not) or a number.
fn cut_json_value(body: &[u8], name: &str) -> Option<Vec<u8>> {
    let key = serde_json::to_string(name).ok()?;
    let at = body.windows(key.len()).position(|w| w == key.as_bytes())?;
    let rest = body.get(at.saturating_add(key.len())..)?.trim_ascii_start();
    let value = rest.strip_prefix(b":")?.trim_ascii_start();
    let Some(text) = value.strip_prefix(b"\"") else {
        let digits = value
            .iter()
            .take_while(|&&b| b.is_ascii_digit() || b"+-.eE".contains(&b))
            .count();
        return value
            .get(..digits)
            .filter(|v| !v.is_empty())
            .map(<[u8]>::to_vec);
    };
    let mut escaped = false;
    for (i, &b) in text.iter().enumerate() {
        if b == b'"' && !escaped {
            let literal = value.get(..i.saturating_add(2))?;
            return serde_json::from_slice::<String>(literal)
                .ok()
                .map(String::into_bytes);
        }
        escaped = b == b'\\' && !escaped;
    }
    Some(text.to_vec())
}

/// The logins in the fields where the profile reads one.
fn login_credentials<'a>(
    view: &'a HttpRequestView,
    fields: &'a [LoginField],
) -> impl Iterator<Item = CapturedCredential> + 'a {
    fields.iter().filter_map(|f| {
        let password = field_value(view, &f.password).filter(|p| !p.is_empty())?;
        let mut username = f.username.as_ref().and_then(|s| field_value(view, s));
        let mut domain = f.domain.as_ref().and_then(|s| field_value(view, s));
        // As the profile runtime splits `DOMAIN\user` and `user@domain`.
        if let Some(u) = &username {
            let split = match f.split_domain {
                SplitDomainSpec::None => None,
                SplitDomainSpec::Backslash => u.iter().position(|&b| b == b'\\').map(|p| (p, true)),
                SplitDomainSpec::At => u.iter().rposition(|&b| b == b'@').map(|p| (p, false)),
            };
            if let Some((at, domain_first)) = split {
                let before = u.get(..at).unwrap_or_default().to_vec();
                let after = u.get(at.saturating_add(1)..).unwrap_or_default().to_vec();
                let (d, name) = if domain_first {
                    (before, after)
                } else {
                    (after, before)
                };
                domain.get_or_insert(d);
                username = Some(name);
            }
        }
        let text = |b: Vec<u8>| String::from_utf8_lossy(&b).into_owned();
        let secret = match String::from_utf8(password) {
            Ok(password) => CapturedSecret::Plaintext { password },
            Err(e) => CapturedSecret::PlaintextBytes {
                password: e.into_bytes(),
            },
        };
        Some(CapturedCredential {
            mechanism: f.mechanism.clone(),
            username: username.map(text),
            domain: domain.map(text),
            workstation: None,
            secret,
        })
    })
}

/// Most URL passwords of one request reported as credentials; past it they stay in the event.
const MAX_URL_CREDENTIALS: usize = 16;

/// The `Basic` credentials with a password that the request's fields hold.
fn basic_fields(view: &HttpRequestView) -> impl Iterator<Item = CapturedCredential> + '_ {
    view.headers
        .iter()
        .filter(|(name, _)| {
            name.eq_ignore_ascii_case(b"authorization")
                || name.eq_ignore_ascii_case(b"proxy-authorization")
        })
        .filter_map(|(_, value)| {
            let value = value.trim_ascii();
            let at = value.iter().position(|&b| b == b' ' || b == b'\t')?;
            let credentials = value.get(at..)?.trim_ascii_start();
            let field = rsh_http::Authorization {
                header: 0,
                proxy: false,
                scheme: RawBytes(Bytes::copy_from_slice(value.get(..at)?)),
                credentials: RawBytes(Bytes::copy_from_slice(credentials)),
            };
            rsh_http::basic_credential(&field).filter(|c| c.secret != CapturedSecret::None)
        })
}

/// The passwords of the URLs in the request's target and fields, percent-decoded: what the
/// server they are meant for would receive.
fn url_credentials(view: &HttpRequestView) -> impl Iterator<Item = CapturedCredential> + '_ {
    std::iter::once(&view.target)
        .chain(view.headers.iter().map(|(_, value)| value))
        .flat_map(|text| {
            let text = String::from_utf8_lossy(text);
            url_passwords(&text)
                .into_iter()
                .filter_map(|(at, user)| {
                    let secret = match String::from_utf8(percent_decode(text.get(at)?, false)) {
                        Ok(password) => CapturedSecret::Plaintext { password },
                        Err(e) => CapturedSecret::PlaintextBytes {
                            password: e.into_bytes(),
                        },
                    };
                    Some(CapturedCredential {
                        mechanism: "url_userinfo".into(),
                        username: user.map(|u| {
                            String::from_utf8_lossy(&percent_decode(&u, false)).into_owned()
                        }),
                        domain: None,
                        workstation: None,
                        secret,
                    })
                })
                .collect::<Vec<_>>()
        })
}

/// Whether two captures are the same proof: same account and secret, or for a
/// challenge–response the same scheme and response (the profile's Digest extractor and the
/// engine's write the challenge inputs in different orders).
fn same_credential(a: &CapturedCredential, b: &CapturedCredential) -> bool {
    // An account with its domain split off (`split_domain`) and the same one written whole.
    let written_whole = |split: &CapturedCredential, whole: &CapturedCredential| match (
        &split.domain,
        &split.username,
        &whole.username,
    ) {
        (Some(d), Some(u), Some(w)) => *w == format!("{d}\\{u}") || *w == format!("{u}@{d}"),
        _ => false,
    };
    if a.username != b.username && !written_whole(a, b) && !written_whole(b, a) {
        return false;
    }
    match (&a.secret, &b.secret) {
        (
            CapturedSecret::ChallengeResponse {
                scheme: sa,
                response: ra,
                ..
            },
            CapturedSecret::ChallengeResponse {
                scheme: sb,
                response: rb,
                ..
            },
        ) => sa.eq_ignore_ascii_case(sb) && ra == rb,
        (x, y) => x == y,
    }
}

/// The identity a credential is checked under. A Digest credential's `domain` is the realm,
/// a protection space rather than an account domain: it is dropped, and the verifier reads
/// the realm from the challenge text.
fn account_identity(c: &CapturedCredential) -> std::borrow::Cow<'_, CapturedCredential> {
    match &c.secret {
        CapturedSecret::ChallengeResponse { scheme, .. }
            if scheme
                .get(..12)
                .is_some_and(|p| p.eq_ignore_ascii_case("http-digest-")) =>
        {
            let mut plain = c.clone();
            plain.domain = None;
            std::borrow::Cow::Owned(plain)
        }
        _ => std::borrow::Cow::Borrowed(c),
    }
}

fn is_accept(d: &AuthDecision) -> bool {
    matches!(d, AuthDecision::Accept { .. })
}

impl HttpSession {
    /// The state of one connection.
    pub fn new(inst: Arc<HttpInstance>, ctx: SessionCtx) -> Self {
        let publisher = Publisher::start(inst.clone(), ctx.clone());
        let budget = Budget::new(
            inst.runtime
                .bundle()
                .spec()
                .limits
                .max_session_held_bytes
                .unwrap_or_else(|| Limits::default().max_session_held_bytes),
        );
        Self {
            budget,
            inst,
            ctx,
            publisher,
            state: tokio::sync::Mutex::new(State::default()),
            pending: parking_lot::Mutex::new(Pending::default()),
        }
    }

    /// A credential the wire engine found (Basic or Digest authorization) in the request
    /// with key `key` (HTTP/1 exchange index, HTTP/2 stream id).
    pub fn engine_credential(&self, key: u64, credential: CapturedCredential) {
        let mut p = self.pending.lock();
        if let Some(r) = p.unanswered.iter_mut().rev().find(|r| r.key == key) {
            if r.credentials.len() < MAX_PENDING_CREDENTIALS {
                r.credentials.push(credential);
            }
        } else if p.credentials.len() < MAX_PENDING_CREDENTIALS {
            p.credentials.push((key, credential));
        }
    }

    /// Keeps a request the handler did not answer until the session ends.
    pub fn unanswered(&self, mut request: Unanswered) {
        let mut guard = self.pending.lock();
        let p = &mut *guard;
        p.open.retain(|o| o.key != request.key || !request.h2);
        // The engine's credentials for it that came before it did.
        let (mine, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut p.credentials)
            .into_iter()
            .partition(|(k, _)| *k == request.key);
        p.credentials = rest;
        let room = MAX_PENDING_CREDENTIALS.saturating_sub(request.credentials.len());
        request
            .credentials
            .extend(mine.into_iter().take(room).map(|(_, c)| c));
        // At most half of the budget: nothing of it is given back before the session ends,
        // and a later request of the connection must still find room.
        let held = p
            .unanswered_held
            .get_or_insert_with(|| self.budget.reserve_at_most(self.budget.max() / 2));
        if p.unanswered.len() < MAX_UNANSWERED
            && held::fit(
                held,
                &mut request.view,
                &mut request.raw,
                request.head_raw.as_ref(),
                &request.trailers,
                &mut request.cut,
            )
        {
            p.unanswered.push(request);
        } else {
            p.unanswered_dropped = p.unanswered_dropped.saturating_add(1);
            // The request is only counted; its passwords keep their events.
            let room = MAX_PENDING_CREDENTIALS.saturating_sub(p.credentials.len());
            let key = request.key;
            p.credentials
                .extend(request.credentials.into_iter().take(room).map(|c| (key, c)));
        }
    }

    /// The events of the requests that were never put to the handler: nothing was executed.
    async fn report_unanswered(&self, st: &mut State) {
        let (requests, dropped, held) = {
            let mut p = self.pending.lock();
            (
                std::mem::take(&mut p.unanswered),
                std::mem::take(&mut p.unanswered_dropped),
                p.unanswered_held.take(),
            )
        };
        for r in requests {
            let ex = ExchangeIn {
                key: r.key,
                view: &r.view,
                raw: r.raw,
                head_raw: r.head_raw,
                h2: r.h2,
                head_request: r.view.method.eq_ignore_ascii_case(b"HEAD"),
                streamed_body: r.body.map(parking_lot::Mutex::new),
                cut: r.cut,
                trailers: r.trailers,
                trailers_omitted: r.trailers_omitted,
                interim_writable: false,
                done: AtomicBool::new(false),
            };
            if !r.counted {
                Metrics::inc(&self.ctx.metrics.requests);
                self.ctx
                    .metrics
                    .decoy(&self.ctx.conn.decoy_id, DecoyCounter::Request);
            }
            let reported = st.reported;
            let presented = self
                .unjudged_credentials(st, r.credentials, ex.view, !r.judged)
                .await;
            let mut event = self.http_event(&ex, &presented, None, None, None, None, None);
            if let (Some(status), Some(http)) = (r.status, event.http.as_mut()) {
                http.response = Some(HttpResponse {
                    status_code: Some(status),
                    ..HttpResponse::default()
                });
            }
            let extra = &mut event.response_mut().extra;
            extra.insert("answered".into(), r.answered.into());
            extra.insert("cause".into(), r.cause.into());
            self.publish(st, &ex, event, reported);
        }
        drop(held);
        if dropped > 0 {
            self.anomaly(
                "unanswered_requests_dropped",
                format!("{dropped} more requests the decoy was not asked about"),
            )
            .await;
        }
        let cut = self.budget.take_cut();
        if cut > 0 {
            self.anomaly(
                "held_bytes_dropped",
                format!(
                    "{cut} body bytes of requests were not held: a connection holds at most {} \
                     bytes of them",
                    self.budget.max()
                ),
            )
            .await;
        }
        let cost = std::mem::take(&mut self.pending.lock().h2_cost);
        if !cost.is_empty() {
            let total = cost.values().fold(0u64, |a, n| a.saturating_add(*n));
            let kinds: Vec<String> = cost
                .iter()
                .map(|(v, n)| {
                    let name = rsh_http2::violation_name(*v);
                    format!("{}: {n}", rsh_profile::anomaly_name(&name))
                })
                .collect();
            self.anomaly(
                "streams_refused",
                format!(
                    "{total} protocol violations cost a stream or the connection ({}): a \
                     request the decoy was never handed has no event of its own, its bytes are \
                     only in the session's recording",
                    kinds.join(", ")
                ),
            )
            .await;
        }
        let unseen = std::mem::take(&mut self.pending.lock().h2_unseen);
        if unseen > 0 {
            self.anomaly(
                "requests_not_handled",
                format!(
                    "{unseen} requests were reset or cut off before the decoy read them: \
                     their bytes are only in the session's recording"
                ),
            )
            .await;
        }
    }

    /// An HTTP/2 request whose body is still to come: kept until its handling hands it over,
    /// and recorded if its stream ends first. `view` is its head.
    pub fn announce(&self, key: u64, view: HttpRequestView) {
        let mut p = self.pending.lock();
        p.h2_seen = p.h2_seen.saturating_add(1);
        if p.open.len() >= MAX_OPEN_UPLOADS {
            p.open.pop_front();
            p.unanswered_dropped = p.unanswered_dropped.saturating_add(1);
        }
        // The view, and the request rebuilt from it as HTTP/1.1.
        let mut held = self.budget.reserve();
        let view = held
            .take_all(held::head_bytes(&view).saturating_mul(2))
            .then_some(view);
        p.open.push_back(OpenUpload {
            key,
            view,
            _held: held,
        });
    }

    /// An HTTP/2 request without a body has reached the session.
    pub fn h2_request(&self) {
        let mut p = self.pending.lock();
        p.h2_seen = p.h2_seen.saturating_add(1);
    }

    /// The client reset stream `key`.
    pub fn h2_reset(&self, key: u64) {
        let mut p = self.pending.lock();
        if p.client_resets.len() >= MAX_ENDED_STREAMS {
            p.client_resets.pop_front();
        }
        p.client_resets.push_back(key);
    }

    /// The engine reset stream `key` for a protocol violation.
    pub fn h2_violation(&self, key: u64) {
        let mut p = self.pending.lock();
        if p.violated.len() >= MAX_ENDED_STREAMS {
            p.violated.pop_front();
        }
        p.violated.push_back(key);
    }

    /// The engine reset a stream, or ended the connection, for a violation of `kind` made
    /// on a stream.
    pub fn h2_stream_cost(&self, kind: Violation) {
        let mut p = self.pending.lock();
        let n = p.h2_cost.entry(kind).or_default();
        *n = n.saturating_add(1);
    }

    /// `count` further violations of `kind` were counted by the engine instead of told: they
    /// join those of its kind that cost a stream.
    pub fn h2_suppressed(&self, kind: Violation, count: u32) {
        if let Some(n) = self.pending.lock().h2_cost.get_mut(&kind) {
            *n = n.saturating_add(u64::from(count));
        }
    }

    /// Why the handling of stream `key` stopped, as far as the stream itself says.
    fn stream_cause(&self, key: u64) -> &'static str {
        let p = self.pending.lock();
        if p.client_resets.contains(&key) {
            "client_reset"
        } else if p.violated.contains(&key) {
            "protocol_violation"
        } else {
            "cancelled"
        }
    }

    /// The HTTP/2 connection ended for `reason`. `requests` is what the engine counted
    /// (`None`: it was stopped and gave no summary).
    pub fn h2_closed(&self, reason: &'static str, requests: Option<u32>) {
        // Announced and never taken by a handler: the stream ended before it was polled.
        let unclaimed: Vec<u64> = self.pending.lock().open.iter().map(|o| o.key).collect();
        for key in unclaimed {
            self.upload_abandoned(key, Collected::default(), None);
        }
        let mut p = self.pending.lock();
        for r in p
            .unanswered
            .iter_mut()
            .filter(|r| r.h2 && r.cause == "cancelled")
        {
            r.cause = reason;
        }
        if let Some(n) = requests {
            p.h2_unseen = u64::from(n).saturating_sub(p.h2_seen);
        }
    }

    /// The guard of an upload's handling.
    pub fn upload_guard(&self, key: u64) -> UploadGuard<'_> {
        UploadGuard {
            session: self,
            key,
            collected: Collected::default(),
            cause: None,
            armed: true,
        }
    }

    /// The guard of a CONNECT tunnel.
    pub fn tunnel_guard(&self, key: u64, authority: &[u8]) -> TunnelGuard<'_> {
        TunnelGuard {
            session: self,
            key,
            authority: authority.to_vec(),
            collected: Collected::default(),
            armed: true,
        }
    }

    /// Records the upload of stream `key` that will not be handed over, with what had
    /// arrived of its body. Nothing when its event is out already.
    fn upload_abandoned(&self, key: u64, mut collected: Collected, cause: Option<&'static str>) {
        let view = {
            let mut p = self.pending.lock();
            let Some(at) = p.open.iter().position(|o| o.key == key) else {
                return;
            };
            let view = p.open.remove(at).and_then(|entry| entry.view);
            if view.is_none() {
                p.unanswered_dropped = p.unanswered_dropped.saturating_add(1);
            }
            view
        };
        let Some(mut view) = view else {
            return;
        };
        let cause = cause.unwrap_or_else(|| self.stream_cause(key));
        // Given back here: the request is charged again as it is kept.
        collected.held = None;
        let streamed = collected.finish(self.inst.http.store_bodies_from);
        view.body = streamed.kept;
        view.body_length = streamed.received;
        let held = u64::try_from(view.body.len()).unwrap_or(u64::MAX);
        let cut = !streamed.complete || streamed.received > held;
        let raw = super::view::h2_to_h1_bytes(&view);
        let credentials = self.trailer_credentials(&view, &streamed.trailers);
        self.unanswered(Unanswered {
            key,
            view,
            raw,
            head_raw: None,
            h2: true,
            cut,
            cause,
            answered: false,
            status: None,
            counted: false,
            judged: false,
            credentials,
            body: (!streamed.in_kept).then_some(streamed.body),
            trailers: streamed.trailers,
            trailers_omitted: streamed.trailers_omitted,
        });
    }

    /// The credentials the trailer fields of a request hold, read as its header fields are:
    /// each gets its event, and is cut from the trailers its request's event lists.
    fn trailer_credentials(
        &self,
        request: &HttpRequestView,
        trailers: &[(Bytes, Bytes)],
    ) -> Vec<CapturedCredential> {
        if trailers.is_empty() {
            return Vec::new();
        }
        let fields = HttpRequestView {
            method: request.method.clone(),
            version: request.version.clone(),
            headers: trailers.to_vec(),
            ..HttpRequestView::default()
        };
        basic_fields(&fields)
            .chain(login_credentials(&fields, &self.inst.login_fields))
            .chain(url_credentials(&fields))
            .take(MAX_URL_CREDENTIALS)
            .collect()
    }

    /// The credential events of a request nothing judged; `emit` is false when they were
    /// published before its handling stopped.
    async fn unjudged_credentials(
        &self,
        st: &mut State,
        engine: Vec<CapturedCredential>,
        view: &HttpRequestView,
        emit: bool,
    ) -> Presented {
        let mut all: Vec<CapturedCredential> = Vec::new();
        let read = engine
            .into_iter()
            .chain(basic_fields(view))
            .chain(login_credentials(view, &self.inst.login_fields))
            .chain(url_credentials(view).take(MAX_URL_CREDENTIALS));
        for c in read {
            if !all.iter().any(|p| p.secret == c.secret) {
                all.push(c);
            }
        }
        if !emit {
            // Counted as reported by this request, so that its objects are marked.
            st.reported = st
                .reported
                .saturating_add(u64::try_from(all.len()).unwrap_or(u64::MAX));
            return Presented::of(&all, &self.inst.password_fields);
        }
        for c in &all {
            if self.inst.auth.is_honey_credential(c) {
                st.honey_used = true;
            }
            let mut credential = CoreCredential::from_captured("http", c, None);
            credential.credential.honey_account = Some(
                c.username
                    .as_deref()
                    .is_some_and(|u| self.inst.auth.is_honey(u)),
            );
            let event = self.ctx.emitter.event(Payload::Credential(credential));
            st.reported = st.reported.saturating_add(1);
            self.ctx.emitter.emit(event).await;
        }
        Presented::of(&all, &self.inst.password_fields)
    }

    /// The engine credentials of request `key`.
    fn take_credentials(&self, key: u64) -> Vec<CapturedCredential> {
        let mut p = self.pending.lock();
        let (mine, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut p.credentials)
            .into_iter()
            .partition(|(k, _)| *k == key);
        p.credentials = rest;
        mine.into_iter().map(|(_, c)| c).collect()
    }

    /// Keeps the head check of request `key` for [`Self::exchange`].
    fn stash_head(&self, key: u64, check: HeadCheck) {
        let mut p = self.pending.lock();
        p.heads.retain(|(k, _)| *k != key);
        if p.heads.len() >= MAX_PENDING_HEADS {
            p.heads.pop_front();
        }
        p.heads.push_back((key, check));
    }

    fn take_head(&self, key: u64) -> Option<HeadCheck> {
        let mut p = self.pending.lock();
        let at = p.heads.iter().position(|(k, _)| *k == key)?;
        p.heads.remove(at).map(|(_, h)| h)
    }

    /// Reports the engine credentials of requests answered on their head (they arrive after
    /// the answer), or with `all` every credential still kept (end of session), leaving out
    /// those the profile reported with the early answer.
    async fn flush_late(&self, st: &mut State, all: bool) {
        let late: Vec<CapturedCredential> = {
            let mut p = self.pending.lock();
            let early: Vec<u64> = p.early.iter().map(|(k, _)| *k).collect();
            let (late, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut p.credentials)
                .into_iter()
                .partition(|(k, _)| all || early.contains(k));
            p.credentials = rest;
            late.into_iter()
                .filter(|(k, c)| {
                    !p.early
                        .iter()
                        .any(|(ek, seen)| ek == k && seen.iter().any(|s| same_credential(s, c)))
                })
                .map(|(_, c)| c)
                .collect()
        };
        if all {
            self.pending.lock().early.clear();
        }
        if !late.is_empty() {
            self.credential_events(st, &[], late, None, None).await;
        }
    }

    /// `http.store_bodies_from`.
    pub fn body_threshold(&self) -> usize {
        self.inst.http.store_bodies_from
    }

    /// The client's HTTP/2 fingerprint (Akamai format).
    pub fn set_h2_fingerprint(&self, fp: String) {
        self.pending.lock().h2_fingerprint = Some(fp);
    }

    /// Ends the session: reports the engine credentials still kept, drops the head checks
    /// of requests never answered, detaches the twin, if any, and waits for the events of
    /// its requests to be published.
    pub async fn finish(&self) {
        let mut st = self.state.lock().await;
        self.report_unanswered(&mut st).await;
        self.flush_late(&mut st, true).await;
        let tunnels = std::mem::take(&mut self.pending.lock().tunnels);
        let threshold = self.body_threshold();
        for (key, authority, collected) in tunnels {
            self.tunnel_closed(key, &authority, collected.finish(threshold))
                .await;
        }
        self.pending.lock().heads.clear();
        let attached = st.twin.take();
        drop(st);
        if let Some(a) = attached {
            self.twin_event(&a, TwinState::Detached, Some("session ended".into()))
                .await;
        }
        self.publisher.drain(&self.ctx.cancel).await;
    }

    /// Publishes a TLS handshake's event once its client hello is stored.
    pub(super) fn hello(&self, event: Event, raw: Vec<u8>) {
        self.publisher.push(Job::Hello(Box::new(event), raw));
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

    /// The profile's bounds on handler variables.
    fn handler_bounds(&self) -> HandlerBounds {
        let spec = &self.inst.runtime.bundle().spec().limits;
        let defaults = Limits::default();
        HandlerBounds {
            max_keys: spec
                .max_handler_state_keys
                .unwrap_or(defaults.max_handler_state_keys),
            max_bytes: spec
                .max_handler_state_bytes
                .unwrap_or(defaults.max_handler_state_bytes),
        }
    }

    /// Hands the request's event over for publication, with what to keep for it.
    /// `reported` is what [`State::reported`] was before the request's credentials were.
    fn publish(&self, st: &State, ex: &ExchangeIn<'_>, mut event: Event, reported: u64) {
        if st.handler_state_kept == Some(ex.key) {
            event
                .response_mut()
                .extra
                .insert("handler_state".into(), "kept".into());
        }
        if ex.h2 {
            self.pending.lock().open.retain(|o| o.key != ex.key);
        }
        // The HTTP/1.1 form of an HTTP/2 request has no trailers: it is not the whole of it.
        let trailers_dropped = ex.h2 && (!ex.trailers.is_empty() || ex.trailers_omitted > 0);
        let streamed = ex
            .streamed_body
            .as_ref()
            .map(|b| std::mem::take(&mut *b.lock()));
        // A body written as it streamed was marked before it could be read.
        let holds = st.reported > reported
            || matches!(streamed, Some(Body::Streamed(_)))
            || self.may_hold_secret(ex);
        let body = streamed.unwrap_or_else(|| {
            let view = ex.view;
            if view.body.is_empty() || view.body.len() < self.inst.http.store_bodies_from {
                return Body::None;
            }
            let media_type = header(&view.headers, "content-type").map(|v| capped(v));
            Body::Held(view.body.clone(), media_type)
        });
        self.publisher.push(Job::Request(Box::new(RequestJob {
            event,
            raw: ex.raw.clone(),
            h2: ex.h2,
            cut: ex.cut || trailers_dropped,
            trailers_dropped,
            body,
            holds,
        })));
        ex.done.store(true, Ordering::Release);
    }

    /// Whether the request holds, or may hold, a secret that no credential event of its own
    /// reports: what decides who may read the objects that keep it.
    fn may_hold_secret(&self, ex: &ExchangeIn<'_>) -> bool {
        const FIELDS: [&str; 3] = ["authorization", "proxy-authorization", "cookie"];
        let named = |line: &str| {
            let line = line.as_bytes();
            ex.raw
                .windows(line.len())
                .any(|w| w.eq_ignore_ascii_case(line))
        };
        ex.view.headers.iter().any(|(n, _)| {
            FIELDS
                .iter()
                .any(|f| n.eq_ignore_ascii_case(f.as_bytes()))
        })
            // A head nothing could parse still names its fields.
            || named("authorization:")
            || named("cookie:")
            || login_credentials(ex.view, &self.inst.login_fields)
                .next()
                .is_some()
            || url_credentials(ex.view).next().is_some()
            || self.inst.auth.contains_password(&ex.raw)
    }

    /// Reads a streamed HTTP/2 body to its end into `collected`: the first `keep` bytes are
    /// kept for the request view, and the whole body is recorded as it arrives (in bounded
    /// memory, the recorder's limits applying) when it reaches `http.store_bodies_from` bytes.
    /// Reading stops when the client closed its side of the connection (`eof`) and nothing is
    /// left to take: no more of the body can come.
    pub async fn stream_body(
        &self,
        body: &mut rsh_http2::RequestBodyStream,
        collected: &mut Collected,
        keep: usize,
        label: &str,
        media_type: Option<String>,
        eof: &CancellationToken,
    ) {
        // The writer opens once the kept prefix no longer holds everything: a smaller body
        // is stored with its request, when its credentials are known.
        let open_at = keep.saturating_add(1);
        loop {
            let chunk = tokio::select! {
                biased;
                c = body.next() => c,
                () = eof.cancelled() => None,
            };
            let Some(chunk) = chunk else {
                break;
            };
            let data = match chunk {
                rsh_http2::BodyChunk::Data(d) => d,
                rsh_http2::BodyChunk::Trailers(fields) => {
                    for f in fields {
                        if collected.trailers.len() >= MAX_EVENT_HEADERS {
                            collected.trailers_omitted =
                                collected.trailers_omitted.saturating_add(1);
                            continue;
                        }
                        let value = f.value.slice(..f.value.len().min(MAX_TRAILER_VALUE));
                        collected.trailers.push((f.name, value));
                    }
                    continue;
                }
                rsh_http2::BodyChunk::End => {
                    collected.complete = true;
                    break;
                }
            };
            let before = usize::try_from(collected.received).unwrap_or(usize::MAX);
            collected.received = collected
                .received
                .saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
            let room = if collected.short {
                0
            } else {
                keep.saturating_sub(collected.kept.len())
            };
            let want = room.min(data.len());
            // Each byte kept is copied into the request rebuilt as HTTP/1.1.
            let got = if want == 0 {
                0
            } else {
                let held = collected.held.get_or_insert_with(|| self.budget.reserve());
                held.take_up_to(want.saturating_mul(2)) / 2
            };
            collected
                .kept
                .extend_from_slice(data.get(..got).unwrap_or_default());
            if got < want {
                collected.short = true;
                self.budget.count_cut(want.saturating_sub(got));
            }
            if collected.failed.is_some() {
                continue;
            }
            // Also as soon as bytes stop being kept: the object then holds them all.
            if collected.writer.is_none()
                && (collected.short || before.saturating_add(data.len()) >= open_at)
            {
                let mut meta = BodyMeta::new(BodyRole::Request);
                // Stored before it can be read: it may hold a credential.
                meta.label = Some(access::label(label, true));
                meta.media_type = media_type.clone();
                match self.ctx.recorder.body_writer(meta).await {
                    Ok(mut w) => {
                        // What came before this chunk is in the kept prefix (`open_at` is
                        // at most `keep`).
                        let prior = collected
                            .kept
                            .get(..before.min(collected.kept.len()))
                            .unwrap_or_default();
                        match w.write(prior).await {
                            Err(e) => collected.failed = Some(not_kept(&e)),
                            Ok(()) => collected.writer = Some(w),
                        }
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, "streamed body not stored");
                        collected.failed = Some(not_kept(&e));
                    }
                }
                if collected.failed.is_some() {
                    continue;
                }
            }
            if collected.writer.is_some() {
                collected.writing = true;
                let written = match collected.writer.as_mut() {
                    Some(w) => w.write(&data).await,
                    None => Ok(()),
                };
                collected.writing = false;
                if let Err(e) = written {
                    tracing::debug!(error = %e, "streamed body not stored");
                    collected.writer = None;
                    collected.failed = Some(not_kept(&e));
                }
            }
        }
    }

    /// Notes in the recording what a CONNECT tunnel carried (never relayed anywhere).
    pub async fn tunnel_closed(&self, key: u64, authority: &[u8], body: StreamedBody) {
        // No answer waits for this one: it is committed here.
        let sha256 = match body.body {
            Body::Streamed(writer) => match writer.finish().await {
                Ok(entry) => Some(entry.sha256.to_hex()),
                Err(e) => {
                    tracing::debug!(error = %e, "tunnel bytes not stored");
                    None
                }
            },
            _ => None,
        };
        let _ = self.ctx.recorder.note(
            "http2_connect_tunnel",
            None,
            &serde_json::json!({
                "stream": key,
                "authority": capped(authority),
                "bytes": body.received,
                "client_ended": body.complete,
                "sha256": sha256,
            }),
        );
    }

    /// The farm's own NTLM/Negotiate exchange (profiles without a `token_exchange`
    /// extractor; with one, the runtime steps the exchange).
    fn ntlm_step(&self, st: &mut State, view: &HttpRequestView) -> Option<NtlmStep> {
        if self.inst.runtime_exchange {
            return None;
        }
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
                out.challenge = Some(token);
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

    /// What the profile runtime is told of this request's authentication (see
    /// [`super::verdict`]); `step` is the NTLM/Negotiate step it made, if any.
    fn auth_extras(&self, view: &HttpRequestView, step: Option<&NtlmStep>) -> RequestExtras {
        let verdict = match step {
            Some(NtlmStep {
                credential: Some((credential, decision)),
                ..
            }) => Some(AuthVerdict::Decided {
                credential: credential.clone(),
                decision: decision.clone(),
            }),
            Some(NtlmStep {
                challenge: Some(token),
                ..
            }) => Some(AuthVerdict::Challenged {
                challenge: token.clone(),
            }),
            Some(_) => Some(AuthVerdict::Failed {
                failure: AuthFailureSpec::Malformed,
            }),
            None => header(&view.headers, "authorization").map(|_| AuthVerdict::Failed {
                failure: AuthFailureSpec::Unsupported,
            }),
        };
        self.inst.verdicts.extras(verdict)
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
        self.honeytoken_events_marked(annotations, None).await;
    }

    /// [`HttpSession::honeytoken_events`]; `pushed_from`: the answer went out as an HTTP/2
    /// server push promised on that client stream (noted in the event's `extra`).
    async fn honeytoken_events_marked(&self, annotations: &Annotations, pushed_from: Option<u32>) {
        let decoy = self.ctx.emitter.stamp().decoy_id.clone();
        let session = self.ctx.conn.session_id.clone();
        for t in &annotations.honeytokens {
            let mut detail = self.inst.honeytokens.emitted(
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
            if let Some(n) = pushed_from {
                detail
                    .extra
                    .insert("http2_pushed_from".into(), serde_json::Value::from(n));
            }
            let event = self.ctx.emitter.event(Payload::Honeytoken(detail));
            self.ctx.emitter.emit(event).await;
        }
    }

    fn note_stage(&self, st: &mut State, annotations: &Annotations) {
        if let Some(stage) = annotations.vuln.as_ref().and_then(|v| v.stage) {
            let s = exploit_stage(stage);
            if stage_rank(s) > stage_rank(st.stage) {
                st.stage = s;
                // Remembered for the actor's next connections to this decoy, whatever
                // service they reach first.
                if let (Some(t), Some(actor)) = (&self.inst.twins, self.ctx.actor.as_deref()) {
                    t.note_actor(
                        &self.ctx.conn.decoy_id,
                        actor,
                        crate::twin::QualifiedActor {
                            exploit_stage: s,
                            reason: format!("http exploit stage {s:?}"),
                            ..crate::twin::QualifiedActor::default()
                        },
                    );
                }
            }
        }
    }

    /// Credential events: the profile's attempts, the engine's not already covered, the NTLM
    /// exchange's, and those the request's own fields hold (`view`). Returns what was
    /// reported: the only passwords the request's event leaves out.
    async fn credential_events(
        &self,
        st: &mut State,
        profile: &[CredentialAttempt],
        engine: Vec<CapturedCredential>,
        ntlm: Option<(CapturedCredential, AuthDecision)>,
        view: Option<&HttpRequestView>,
    ) -> Presented {
        // An extractor that took the farm exchange's verdict records the exchange's own
        // credential, which is reported once (below).
        let mut all: Vec<(CapturedCredential, AuthDecision)> = profile
            .iter()
            .filter(|a| !ntlm.as_ref().is_some_and(|(c, _)| *c == a.credential))
            .map(|a| (a.credential.clone(), a.decision.clone()))
            .collect();
        for c in engine {
            if !all.iter().any(|(p, _)| same_credential(p, &c)) {
                let d = self.inst.auth.decide("http", &account_identity(&c));
                all.push((c, d));
            }
        }
        if let Some(n) = ntlm {
            all.push(n);
        }
        // A `Basic` field no engine reported (a tab after the scheme over HTTP/2).
        for c in view.into_iter().flat_map(basic_fields) {
            if !all.iter().any(|(p, _)| p.secret == c.secret) {
                let d = self.inst.auth.decide("http", &account_identity(&c));
                all.push((c, d));
            }
        }
        // The passwords of URLs: nothing is decided on them.
        let mut urls: Vec<CapturedCredential> = Vec::new();
        for c in view.into_iter().flat_map(url_credentials) {
            if urls.len() < MAX_URL_CREDENTIALS
                && !all.iter().any(|(p, _)| p.secret == c.secret)
                && !urls.iter().any(|p| p.secret == c.secret)
            {
                urls.push(c);
            }
        }
        self.note_credentials(st, all.iter().map(|(c, d)| (c, d)));
        let decided = all.iter().map(|(c, d)| (c, Some(d)));
        for (c, d) in decided.chain(urls.iter().map(|c| (c, None))) {
            let mut credential = CoreCredential::from_captured("http", c, d);
            credential.credential.honey_account = Some(
                c.username
                    .as_deref()
                    .is_some_and(|u| self.inst.auth.is_honey(u)),
            );
            let event = self.ctx.emitter.event(Payload::Credential(credential));
            st.reported = st.reported.saturating_add(1);
            self.ctx.emitter.emit(event).await;
        }
        Presented::of(
            all.iter().map(|(c, _)| c).chain(&urls),
            &self.inst.password_fields,
        )
    }

    fn session_facts(&self, st: &State) -> SessionFacts {
        let conn = &self.ctx.conn;
        let watch = self
            .inst
            .twins
            .as_ref()
            .is_some_and(|t| t.watchlisted(self.ctx.actor.as_deref(), conn.peer.ip()));
        // What earlier sessions of the actor showed on this decoy counts too.
        let earlier = self.inst.twins.as_ref().and_then(|t| {
            self.ctx
                .actor
                .as_deref()
                .and_then(|a| t.qualified_actor(&conn.decoy_id, a))
        });
        let mut stage = st.stage;
        if let Some(e) = &earlier
            && stage_rank(e.exploit_stage) > stage_rank(stage)
        {
            stage = e.exploit_stage;
        }
        SessionFacts {
            session_id: conn.session_id.clone(),
            exploit_stage: stage,
            honey_credential_used: st.honey_used
                || earlier.as_ref().is_some_and(|e| e.honey_credential_used),
            actor_watchlisted: watch,
            source_class: None,
            exposure_class: Some(self.ctx.emitter.stamp().exposure.as_str().to_owned()),
        }
    }

    /// Tries to hand the session to a twin. `None` when the decoy has no twin.
    async fn try_twin(
        &self,
        st: &mut State,
        ex: &ExchangeIn<'_>,
    ) -> Option<Result<TwinAnswer, String>> {
        let dt = self.inst.twin.as_ref()?;
        let manager = self.inst.twins.as_ref()?;
        if self.ctx.recorder.must_stop() {
            manager
                .gate()
                .recorder_failed("session recorder failed closed");
            return Some(Err("session recording failed".into()));
        }
        if let Some(actor) = self.ctx.actor.as_deref() {
            manager.recall_actor(&self.ctx.conn.decoy_id, actor).await;
        }
        let facts = self.session_facts(st);
        let requester =
            crate::twin::TwinManager::requester(self.ctx.actor.as_deref(), self.ctx.conn.peer.ip());
        let slot = match manager.acquire_for(dt, &facts, &requester).await {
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
            Ok(answer) => {
                Metrics::inc(&self.ctx.metrics.misses_twin);
                self.ctx
                    .metrics
                    .decoy(&self.ctx.conn.decoy_id, DecoyCounter::Twin);
                st.twin = Some(attached);
                Some(Ok(answer))
            }
            Err(e) => {
                Metrics::inc(&self.ctx.metrics.twin_failures);
                self.twin_event(&attached, TwinState::Failed, Some(e.clone()))
                    .await;
                Some(Err(e))
            }
        }
    }

    /// Checks a request on its head, before its body is read (`Runtime::check_head`): the
    /// runtime counts the request and steps the extractors that read only the head, and
    /// answers now when the route it selects says so (`before_body`, rsh-profile FORMAT.md
    /// §4.6): the plan to send and what becomes of the unread body. Otherwise
    /// [`HeadReply::Read`]: write its interim responses (`HeadCheck::interim`, the route's
    /// `before: body` entries), read the body, then call [`Self::exchange`] with the same key,
    /// which completes the check (and does not repeat them).
    ///
    /// Not checked: a session already on a twin (the twin answers the whole request), and a
    /// request carrying an NTLM/Negotiate token when the farm runs the profile's token
    /// exchange (it steps on the whole request). An early answer is not kept for a later
    /// twin replay: its body was never read, so the request cannot be replayed whole.
    pub async fn before_body(&self, ex: ExchangeIn<'_>) -> HeadReply {
        let mut st = self.state.lock().await;
        self.publisher.room().await;
        self.flush_late(&mut st, false).await;
        if st.twin.is_some() {
            return HeadReply::Read(Vec::new());
        }
        if self.inst.ntlm.is_some()
            && !self.inst.runtime_exchange
            && let Some(v) = header(&ex.view.headers, "authorization")
            && !matches!(
                rsh_proto_ntlm::parse_authorization(v, MAX_AUTH_TOKEN),
                Ok(None)
            )
        {
            return HeadReply::Read(Vec::new());
        }
        let conn = self.ctx.emitter.conn();
        let rctx = RequestContext {
            conn: &conn,
            actor: self.ctx.actor.as_deref(),
        };
        let extras = self.auth_extras(ex.view, None);
        let (outcome, kept) = observing_reads(
            self.handler_bounds(),
            self.inst
                .runtime
                .check_head_with_extras(ex.view, &rctx, &extras),
        )
        .await;
        if kept {
            st.handler_state_kept = Some(ex.key);
        }
        let early = match outcome {
            HeadOutcome::Continue(check) => {
                let interim = check.interim().to_vec();
                self.stash_head(ex.key, check);
                return HeadReply::Read(interim);
            }
            HeadOutcome::Answer(a) => a,
        };
        let metrics = &self.ctx.metrics;
        Metrics::inc(&metrics.requests);
        metrics.decoy(&self.ctx.conn.decoy_id, DecoyCounter::Request);
        // The engine reports a request's credentials once its answer is chosen: those of
        // this one come after, and are matched against what the profile reports here.
        let engine_creds = self.take_credentials(ex.key);
        let plan = early.plan;
        {
            let mut p = self.pending.lock();
            if p.early.len() >= MAX_EARLY {
                p.early.pop_front();
            }
            p.early.push_back((
                ex.key,
                plan.annotations
                    .credentials
                    .iter()
                    .map(|a| a.credential.clone())
                    .collect(),
            ));
        }
        self.note_stage(&mut st, &plan.annotations);
        let reported = st.reported;
        let presented = self
            .credential_events(
                &mut st,
                &plan.annotations.credentials,
                engine_creds,
                None,
                Some(ex.view),
            )
            .await;
        let info = info_from_plan(&plan);
        let mut event = self.http_event(
            &ex,
            &presented,
            info.as_ref(),
            Some(basis_of(plan.annotations.source)),
            Some(&plan.annotations),
            None,
            None,
        );
        event.response_mut().extra.insert(
            "before_body".into(),
            serde_json::to_value(early.body).unwrap_or(serde_json::Value::Null),
        );
        // Answered on its head: a body it declares is not among the bytes held.
        let ex = ExchangeIn {
            cut: ex.cut || declares_body(ex.view),
            ..ex
        };
        self.publish(&st, &ex, event, reported);
        self.honeytoken_events(&plan.annotations).await;
        HeadReply::Early(Box::new(plan), early.body)
    }

    /// Answers one request.
    pub async fn exchange(&self, ex: ExchangeIn<'_>) -> Reply {
        let metrics = &self.ctx.metrics;
        Metrics::inc(&metrics.requests);
        metrics.decoy(&self.ctx.conn.decoy_id, DecoyCounter::Request);
        // Dropped before the request's event is handed over (the session was stopped, the
        // stream reset), it records the request all the same.
        let mut cut_short = CutShort::new(self, &ex);
        let mut st = self.state.lock().await;
        self.publisher.room().await;
        self.flush_late(&mut st, false).await;
        let mut engine_creds = self.take_credentials(ex.key);
        engine_creds.extend(self.trailer_credentials(ex.view, &ex.trailers));
        cut_short.engine.clone_from(&engine_creds);
        // Taken whatever answers: a check left behind would be completed by another request.
        let head_check = self.take_head(ex.key);
        let reported = st.reported;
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
                Ok(answer) => {
                    cut_short.judged = true;
                    let presented = self
                        .credential_events(&mut st, &[], engine_creds, None, Some(ex.view))
                        .await;
                    let info = info_from_twin(&answer);
                    let event = self.http_event(
                        &ex,
                        &presented,
                        Some(&info),
                        Some(Basis::Twin),
                        None,
                        None,
                        None,
                    );
                    self.publish(&st, &ex, event, reported);
                    st.history.push(ex.raw.clone(), max_requests, max_bytes);
                    return Reply::Twin(Box::new(answer));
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
        let extras = self.auth_extras(ex.view, ntlm.as_ref());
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
        let (outcome, kept) = observing_reads(self.handler_bounds(), async {
            match head_check {
                Some(check) => {
                    self.inst
                        .runtime
                        .respond_after_head_with_extras(ex.view, &rctx, check, &extras)
                        .await
                }
                None => {
                    self.inst
                        .runtime
                        .respond_with_extras(ex.view, &rctx, &extras)
                        .await
                }
            }
        })
        .await;
        if kept {
            st.handler_state_kept = Some(ex.key);
        }
        let reply = match outcome {
            Outcome::Answer(mut plan) => {
                self.note_stage(&mut st, &plan.annotations);
                cut_short.judged = true;
                let presented = self
                    .credential_events(
                        &mut st,
                        &plan.annotations.credentials,
                        engine_creds,
                        ntlm_cred,
                        Some(ex.view),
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
                let mut event = self.http_event(
                    &ex,
                    &presented,
                    info.as_ref(),
                    Some(basis_of(plan.annotations.source)),
                    Some(&plan.annotations),
                    None,
                    None,
                );
                note_interim_not_sent(&mut event, &ex, &plan);
                self.publish(&st, &ex, event, reported);
                self.honeytoken_events(&plan.annotations).await;
                Reply::Profile(Box::new(plan))
            }
            Outcome::Miss(miss) => {
                Metrics::inc(&metrics.misses);
                metrics.decoy(&self.ctx.conn.decoy_id, DecoyCounter::Miss);
                cut_short.judged = true;
                let presented = self
                    .credential_events(
                        &mut st,
                        &miss.credentials,
                        engine_creds,
                        ntlm_cred,
                        Some(ex.view),
                    )
                    .await;
                match self.try_twin(&mut st, &ex).await {
                    Some(Ok(answer)) => {
                        let info = info_from_twin(&answer);
                        let event = self.http_event(
                            &ex,
                            &presented,
                            Some(&info),
                            Some(Basis::Twin),
                            None,
                            Some(&miss),
                            None,
                        );
                        self.publish(&st, &ex, event, reported);
                        Reply::Twin(Box::new(answer))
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
                                let mut event = self.http_event(
                                    &ex,
                                    &presented,
                                    info.as_ref(),
                                    Some(Basis::Degraded),
                                    Some(&plan.annotations),
                                    Some(&miss),
                                    refusal.as_deref(),
                                );
                                note_interim_not_sent(&mut event, &ex, &plan);
                                self.publish(&st, &ex, event, reported);
                                Reply::Profile(plan)
                            }
                            None => {
                                let event = self.http_event(
                                    &ex,
                                    &presented,
                                    None,
                                    None,
                                    None,
                                    Some(&miss),
                                    refusal.as_deref(),
                                );
                                self.publish(&st, &ex, event, reported);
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

    /// Answers a request the decoy promised itself: an HTTP/2 server push, promised on the
    /// client's stream `pushed_from`. The client never sent it, so it is not an attacker
    /// request: no request event, request metrics, credential capture, NTLM step, exploit
    /// stage, twin relay or replay history. The profile answers it as it answers any request
    /// (its own state may step, as on the reference server that pushes); a miss with no
    /// degraded answer is [`Reply::Close`], which the HTTP/2 front turns into no answer on
    /// the promised stream rather than closing the client's connection. The recording notes
    /// each push (`http2_push`), and tokens the pushed answer plants are reported with the
    /// push marked.
    pub async fn pushed(&self, ex: ExchangeIn<'_>, pushed_from: u32) -> Reply {
        // Taken like an exchange: the profile answers one request of the connection at a
        // time.
        let _st = self.state.lock().await;
        let conn = self.ctx.emitter.conn();
        let rctx = RequestContext {
            conn: &conn,
            actor: self.ctx.actor.as_deref(),
        };
        // A pushed request is the server's own: no exchange is run for it.
        let extras = self.auth_extras(ex.view, None);
        let (outcome, _) = observing_reads(
            self.handler_bounds(),
            self.inst
                .runtime
                .respond_with_extras(ex.view, &rctx, &extras),
        )
        .await;
        let (reply, plan_note) = match outcome {
            Outcome::Answer(plan) => {
                let status = info_from_plan(&plan).and_then(|i| i.status);
                let note = (
                    status,
                    Some(basis_of(plan.annotations.source)),
                    Some(plan.annotations.route_id.clone()),
                );
                self.honeytoken_events_marked(&plan.annotations, Some(pushed_from))
                    .await;
                (Reply::Profile(Box::new(plan)), note)
            }
            Outcome::Miss(miss) => match miss.degraded {
                Some(plan) => {
                    let status = info_from_plan(&plan).and_then(|i| i.status);
                    let note = (
                        status,
                        Some(Basis::Degraded),
                        Some(plan.annotations.route_id.clone()),
                    );
                    self.honeytoken_events_marked(&plan.annotations, Some(pushed_from))
                        .await;
                    (Reply::Profile(plan), note)
                }
                None => (Reply::Close, (None, None, None)),
            },
        };
        let (status, basis, route) = plan_note;
        let _ = self.ctx.recorder.note(
            "http2_push",
            None,
            &serde_json::json!({
                "stream": ex.key,
                "pushed_from": pushed_from,
                "method": capped(&ex.view.method),
                "target": capped(&ex.view.target),
                "status": status,
                "basis": basis.map(Basis::as_str),
                "route": route,
                "answered": !matches!(reply, Reply::Close),
            }),
        );
        reply
    }

    #[allow(clippy::too_many_arguments)]
    fn http_event(
        &self,
        ex: &ExchangeIn<'_>,
        presented: &Presented,
        response: Option<&ResponseInfo>,
        basis: Option<Basis>,
        annotations: Option<&Annotations>,
        miss: Option<&Miss>,
        twin_refusal: Option<&str>,
    ) -> Event {
        let view = ex.view;
        // What the request presented as a password goes in its credential event: it is cut
        // where it was read, before the length limit.
        let text = |b: &[u8]| match presented.url(&String::from_utf8_lossy(b)) {
            Some(cut) => crate::shared::text::cap(&cut, MAX_EVENT_VALUE),
            None => capped(b),
        };
        let target = lossy(&view.target);
        let target = presented.target(&target).unwrap_or(target);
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
            referrer: header(&view.headers, "referer").map(|v| text(v)),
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
                    value: Some(
                        match presented.header(&lossy(n), &String::from_utf8_lossy(v)) {
                            Some(cut) => crate::shared::text::cap(&cut, MAX_EVENT_VALUE),
                            None => capped(v),
                        },
                    ),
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
            raw_target: Some(crate::shared::text::cap(&target, MAX_EVENT_VALUE)),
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
        if !ex.trailers.is_empty() {
            let trailers = serde_json::to_value(fields(&ex.trailers)).unwrap_or_default();
            detail.extra.insert("request_trailers".into(), trailers);
        }
        if ex.trailers_omitted > 0 {
            detail.extra.insert(
                "request_trailers_omitted".into(),
                ex.trailers_omitted.into(),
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
                original: Some(crate::shared::text::cap(&target, MAX_EVENT_VALUE)),
                path: Some(path),
                query,
                domain,
                ..Url::default()
            }),
            user_agent: header(&view.headers, "user-agent").map(|ua| UserAgent {
                original: Some(text(ua)),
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
        event
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_json_password_of_digits_or_cut_short_is_read() {
        let source = FieldSourceSpec::Json("password".to_owned());
        let read = |body: &'static str| {
            let view = HttpRequestView::new("POST", "/login").with_body(body);
            field_value(&view, &source).map(|v| String::from_utf8_lossy(&v).into_owned())
        };
        assert_eq!(
            read(r#"{"password": 48151623}"#).as_deref(),
            Some("48151623")
        );
        // The body stops short: the client left.
        assert_eq!(read(r#"{"password": 4815"#).as_deref(), Some("4815"));
        assert_eq!(read(r#"{"password": "a\"b","x""#).as_deref(), Some("a\"b"));
        assert_eq!(
            read(r#"{"password": "correct-ho"#).as_deref(),
            Some("correct-ho")
        );
        assert_eq!(read(r#"{"password": "#), None);
        assert_eq!(read(r#"{"password": true}"#), None);
    }
}
