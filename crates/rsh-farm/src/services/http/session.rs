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
//! fields where the profile reads a login, whatever route it was for.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use bytes::Bytes;
use rsh_base::{AuthDecision, CapturedCredential, CapturedSecret, TokenExchange, TokenStep};
use rsh_core::AttackStage;
use rsh_core::event::{
    AnomalyDetail, Capture, CredentialAttempt as CoreCredential, Event, HeaderField, Http,
    HttpBody, HttpDetail, HttpRequest, HttpResponse, HttpTransaction, Payload, TwinDetail,
    TwinState, Url, UserAgent,
};
use rsh_fingerprint::{FingerprintKind, Material, Registry};
use rsh_http::RawBytes;
use rsh_profile::spec::{
    AuthFailureSpec, FieldSourceSpec, OutcomeKindSpec, SplitDomainSpec, StageSpec,
};
use rsh_profile::{
    Annotations, AuthVerdict, CredentialAttempt, HeadCheck, HeadOutcome, HttpRequestView, Miss,
    Outcome, PlannedHeader, PlannedMessage, RequestContext, RequestExtras, ResponsePlan,
    ResponseSource,
};
use rsh_recorder::{BodyMeta, BodyRole, RecorderError, Sha256Digest, StorageError};
use rsh_twin::{ExploitStage, SessionFacts};

use super::HttpInstance;
use super::plan::{TwinAnswer, head_fields, read_response};
use super::relay::{self, Attached, History};
use crate::events::{Basis, annotate_response};
use crate::metrics::{DecoyCounter, Metrics};
use crate::services::SessionCtx;
use crate::shared::access;
use crate::shared::honeytokens::TokenRef;
use crate::shared::redact::{Presented, percent_decode, percent_decode_bytes, url_passwords};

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
    /// The body was already recorded as it streamed (HTTP/2 uploads and tunnels): its
    /// artifact digest, if one was stored. `None`: the session stores the view's body.
    pub streamed_body: Option<Option<String>>,
    /// `raw` is not the whole request: its body was not read, or more was sent than was
    /// held.
    pub cut: bool,
    /// Why the streamed body was not stored, when it should have been.
    pub body_not_kept: Option<&'static str>,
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
            body_not_kept: None,
        }
    }
}

/// Whether the request's head announces a body.
fn declares_body(view: &HttpRequestView) -> bool {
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

/// A request read from a client that could no longer be answered.
#[derive(Debug)]
pub struct Unanswered {
    /// The request's key on its connection.
    pub key: u64,
    pub view: HttpRequestView,
    /// The request's bytes as they arrived.
    pub raw: Bytes,
    pub head_raw: Option<Bytes>,
    /// As [`ExchangeIn::cut`].
    pub cut: bool,
    /// Why it could not be answered.
    pub cause: &'static str,
    /// The credentials the wire engine found in it.
    pub credentials: Vec<CapturedCredential>,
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
    /// Requests of new bytes this connection has tried to keep as objects.
    stored: u32,
    /// The ones kept, by the digest of their bytes: the same bytes again cost nothing.
    kept: HashMap<Sha256Digest, KeptRequest>,
}

/// A request kept as an object.
#[derive(Clone, Copy)]
struct KeptRequest {
    /// The object's digest.
    object: Sha256Digest,
    /// Whether the object is shorter than what was given to the recorder.
    truncated: bool,
    /// Whether it was stored marked as holding a credential.
    marked: bool,
}

/// Why the recorder did not store something: what the event says is missing.
fn not_kept(error: &RecorderError) -> &'static str {
    match error {
        // The sink's budget for what clients send ([`crate::objects`]).
        RecorderError::Storage(StorageError::Refused(_)) => "budget",
        // The recording's own limit on bodies.
        RecorderError::Limit(_) => "limit",
        _ => "storage",
    }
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
    /// Those past [`MAX_UNANSWERED`].
    unanswered_dropped: u64,
    h2_fingerprint: Option<String>,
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

/// A request body read as it streamed ([`HttpSession::stream_body`]).
#[derive(Debug, Default)]
pub struct StreamedBody {
    /// The first bytes, up to the limit given.
    pub kept: Bytes,
    /// Every byte received.
    pub received: u64,
    /// The client ended the stream (`false`: reset, or the connection ended first).
    pub complete: bool,
    /// Digest of the stored body, when it was stored.
    pub body_ref: Option<String>,
    /// Every byte is in `kept` and nothing was stored: the session stores it with the
    /// request.
    pub in_kept: bool,
    /// Why the body was not stored, when it should have been.
    pub not_kept: Option<&'static str>,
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
        FieldSourceSpec::Json(name) => serde_json::from_slice::<serde_json::Value>(&view.body)
            .ok()?
            .get(name)?
            .as_str()
            .map(|v| v.as_bytes().to_vec()),
        // The engine reads the `Basic` field.
        FieldSourceSpec::BasicUsername | FieldSourceSpec::BasicPassword => None,
    }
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
        Self {
            inst,
            ctx,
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

    /// Keeps a request that will not be answered until the session ends.
    pub fn unanswered(&self, request: Unanswered) {
        let mut p = self.pending.lock();
        if p.unanswered.len() < MAX_UNANSWERED {
            p.unanswered.push(request);
        } else {
            p.unanswered_dropped = p.unanswered_dropped.saturating_add(1);
        }
    }

    /// The events of the requests a departed client had sent: nothing was executed.
    async fn report_unanswered(&self, st: &mut State) {
        let (requests, dropped) = {
            let mut p = self.pending.lock();
            (
                std::mem::take(&mut p.unanswered),
                std::mem::take(&mut p.unanswered_dropped),
            )
        };
        for r in requests {
            let ex = ExchangeIn {
                key: r.key,
                view: &r.view,
                raw: r.raw,
                head_raw: r.head_raw,
                h2: false,
                head_request: r.view.method.eq_ignore_ascii_case(b"HEAD"),
                streamed_body: None,
                body_not_kept: None,
                cut: r.cut,
            };
            Metrics::inc(&self.ctx.metrics.requests);
            self.ctx
                .metrics
                .decoy(&self.ctx.conn.decoy_id, DecoyCounter::Request);
            let reported = st.reported;
            let presented = self.unjudged_credentials(st, r.credentials, ex.view).await;
            let mut event = self.http_event(&ex, &presented, None, None, None, None, None);
            let extra = &mut event.response_mut().extra;
            extra.insert("answered".into(), false.into());
            extra.insert("cause".into(), r.cause.into());
            self.publish(st, &ex, event, reported).await;
        }
        if dropped > 0 {
            self.anomaly(
                "unanswered_requests_dropped",
                format!("{dropped} more requests of a client that had left"),
            )
            .await;
        }
    }

    /// The credential events of a request nothing judged.
    async fn unjudged_credentials(
        &self,
        st: &mut State,
        engine: Vec<CapturedCredential>,
        view: &HttpRequestView,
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

    /// The client's HTTP/2 fingerprint (Akamai format).
    pub fn set_h2_fingerprint(&self, fp: String) {
        self.pending.lock().h2_fingerprint = Some(fp);
    }

    /// Ends the session: reports the engine credentials still kept, drops the head checks
    /// of requests never answered, detaches the twin, if any.
    pub async fn finish(&self) {
        let mut st = self.state.lock().await;
        self.report_unanswered(&mut st).await;
        self.flush_late(&mut st, true).await;
        self.pending.lock().heads.clear();
        let attached = st.twin.take();
        drop(st);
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

    /// Keeps the request's bytes and its body as objects of the recording, names them in its
    /// event and publishes it. `reported` is what [`State::reported`] was before the
    /// request's credentials were.
    async fn publish(&self, st: &mut State, ex: &ExchangeIn<'_>, mut event: Event, reported: u64) {
        // A body stored as it streamed was marked before it could be read.
        let holds = st.reported > reported
            || matches!(ex.streamed_body, Some(Some(_)))
            || self.may_hold_secret(ex);
        let mut extra = serde_json::Map::new();
        let body_ref = match &ex.streamed_body {
            Some(r) => r.clone(),
            None => match self.store_body(ex.view, holds).await {
                Ok(r) => r,
                Err(why) => {
                    extra.insert("request_body_not_kept".into(), why.into());
                    None
                }
            },
        };
        if let Some(why) = ex.body_not_kept {
            extra.insert("request_body_not_kept".into(), why.into());
        }
        self.keep_request(st, ex, holds, &mut extra).await;
        if holds && (body_ref.is_some() || extra.contains_key("request_sha256")) {
            extra.insert("request_access".into(), "credential".into());
        }
        if body_ref.is_some() || !extra.is_empty() {
            let capture = event.rshoney.capture.get_or_insert_with(Capture::default);
            capture.request_body_sha256 = body_ref;
            capture.extra.extend(extra);
        }
        self.ctx.emitter.emit(event).await;
    }

    /// The request as one object, head and body as received, cut at the policy's limit: what
    /// a replay sends again.
    async fn keep_request(
        &self,
        st: &mut State,
        ex: &ExchangeIn<'_>,
        holds: bool,
        out: &mut serde_json::Map<String, serde_json::Value>,
    ) {
        let limits = &self.inst.policy.limits;
        if limits.stored_request_bytes == 0 || ex.raw.is_empty() {
            return;
        }
        let kept = ex
            .raw
            .get(..ex.raw.len().min(limits.stored_request_bytes))
            .unwrap_or_default();
        let bytes = Sha256Digest::of(kept);
        let object = match st.kept.get(&bytes) {
            Some(k) if k.marked || !holds => *k,
            _ => {
                if st.stored >= limits.stored_requests {
                    out.insert("request_not_kept".into(), "limit".into());
                    return;
                }
                st.stored = st.stored.saturating_add(1);
                let mut meta = BodyMeta::new(BodyRole::Request);
                meta.label = Some(access::label("http-request", holds));
                meta.media_type = Some("application/http".into());
                match self.ctx.recorder.store_body(meta, kept).await {
                    Ok(entry) => {
                        let k = KeptRequest {
                            object: entry.sha256,
                            truncated: entry.truncated,
                            marked: holds,
                        };
                        st.kept.insert(bytes, k);
                        k
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, "request not stored");
                        out.insert("request_not_kept".into(), not_kept(&e).into());
                        return;
                    }
                }
            }
        };
        let cut = ex.cut || object.truncated || kept.len() < ex.raw.len();
        // HTTP/2 has no such bytes on the wire: this is its HTTP/1.1 form.
        let form = if ex.h2 { "rebuilt" } else { "wire" };
        out.insert("request_sha256".into(), object.object.to_hex().into());
        out.insert("request_bytes".into(), ex.raw.len().into());
        out.insert("request_truncated".into(), cut.into());
        out.insert("request_form".into(), form.into());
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

    /// Stores the body of a request: its digest, `None` for a body too small to be one
    /// object, or why it was not stored.
    async fn store_body(
        &self,
        view: &HttpRequestView,
        holds: bool,
    ) -> Result<Option<String>, &'static str> {
        if view.body.is_empty() || view.body.len() < self.inst.http.store_bodies_from {
            return Ok(None);
        }
        let mut meta = BodyMeta::new(BodyRole::Request);
        meta.label = Some(access::label("http-request-body", holds));
        meta.media_type = header(&view.headers, "content-type").map(|v| capped(v));
        match self.ctx.recorder.store_body(meta, &view.body).await {
            Ok(entry) => Ok(Some(entry.sha256.to_hex())),
            Err(e) => {
                tracing::debug!(error = %e, "request body not stored");
                Err(not_kept(&e))
            }
        }
    }

    /// The farm's own NTLM/Negotiate exchange (profiles without a `token_exchange`
    /// extractor; with one, the runtime steps the exchange).
    /// Reads a streamed HTTP/2 body to its end: the first `keep` bytes are kept for the
    /// request view, and the whole body is recorded as it arrives (in bounded memory, the
    /// recorder's limits applying) when it reaches `http.store_bodies_from` bytes.
    pub async fn stream_body(
        &self,
        body: &mut rsh_http2::RequestBodyStream,
        keep: usize,
        label: &str,
        media_type: Option<String>,
    ) -> StreamedBody {
        let threshold = self.inst.http.store_bodies_from.max(1);
        // The writer opens once the kept prefix no longer holds everything: a smaller body
        // is stored with its request, when its credentials are known.
        let open_at = keep.saturating_add(1);
        let mut kept = bytes::BytesMut::new();
        let mut received: u64 = 0;
        let mut complete = false;
        let mut writer: Option<rsh_recorder::BodyWriter> = None;
        let mut failed: Option<&'static str> = None;
        while let Some(chunk) = body.next().await {
            let data = match chunk {
                rsh_http2::BodyChunk::Data(d) => d,
                rsh_http2::BodyChunk::Trailers(_) => continue,
                rsh_http2::BodyChunk::End => {
                    complete = true;
                    break;
                }
            };
            let before = usize::try_from(received).unwrap_or(usize::MAX);
            received = received.saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
            let room = keep.saturating_sub(kept.len());
            kept.extend_from_slice(data.get(..room.min(data.len())).unwrap_or_default());
            if failed.is_some() {
                continue;
            }
            if writer.is_none() && before.saturating_add(data.len()) >= open_at {
                let mut meta = BodyMeta::new(BodyRole::Request);
                // Stored before it can be read: it may hold a credential.
                meta.label = Some(access::label(label, true));
                meta.media_type = media_type.clone();
                match self.ctx.recorder.body_writer(meta).await {
                    Ok(mut w) => {
                        // What came before this chunk is in the kept prefix (`open_at` is
                        // at most `keep`).
                        let prior = kept.get(..before.min(kept.len())).unwrap_or_default();
                        match w.write(prior).await {
                            Err(e) => failed = Some(not_kept(&e)),
                            Ok(()) => writer = Some(w),
                        }
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, "streamed body not stored");
                        failed = Some(not_kept(&e));
                    }
                }
                if failed.is_some() {
                    continue;
                }
            }
            if let Some(w) = writer.as_mut()
                && let Err(e) = w.write(&data).await
            {
                tracing::debug!(error = %e, "streamed body not stored");
                writer = None;
                failed = Some(not_kept(&e));
            }
        }
        let in_kept = failed.is_none()
            && writer.is_none()
            && received == u64::try_from(kept.len()).unwrap_or(0);
        let body_ref = match writer {
            Some(w) if received >= u64::try_from(threshold).unwrap_or(u64::MAX) => {
                match w.finish().await {
                    Ok(entry) => Some(entry.sha256.to_hex()),
                    Err(e) => {
                        tracing::debug!(error = %e, "streamed body not stored");
                        failed = Some(not_kept(&e));
                        None
                    }
                }
            }
            // Below the threshold: dropping the writer discards what it wrote.
            _ => None,
        };
        StreamedBody {
            kept: kept.freeze(),
            received,
            complete,
            body_ref,
            in_kept,
            not_kept: failed,
        }
    }

    /// Notes in the recording what a CONNECT tunnel carried (never relayed anywhere).
    pub fn tunnel_closed(&self, key: u64, authority: &[u8], body: &StreamedBody) {
        let _ = self.ctx.recorder.note(
            "http2_connect_tunnel",
            None,
            &serde_json::json!({
                "stream": key,
                "authority": capped(authority),
                "bytes": body.received,
                "client_ended": body.complete,
                "sha256": body.body_ref,
            }),
        );
    }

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
        let early = match self
            .inst
            .runtime
            .check_head_with_extras(ex.view, &rctx, &extras)
            .await
        {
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
        self.publish(&mut st, &ex, event, reported).await;
        self.honeytoken_events(&plan.annotations).await;
        HeadReply::Early(Box::new(plan), early.body)
    }

    /// Answers one request.
    pub async fn exchange(&self, ex: ExchangeIn<'_>) -> Reply {
        let metrics = &self.ctx.metrics;
        Metrics::inc(&metrics.requests);
        metrics.decoy(&self.ctx.conn.decoy_id, DecoyCounter::Request);
        let mut st = self.state.lock().await;
        self.flush_late(&mut st, false).await;
        let engine_creds = self.take_credentials(ex.key);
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
                    self.publish(&mut st, &ex, event, reported).await;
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
        let outcome = match head_check {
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
        };
        let reply = match outcome {
            Outcome::Answer(mut plan) => {
                self.note_stage(&mut st, &plan.annotations);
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
                let event = self.http_event(
                    &ex,
                    &presented,
                    info.as_ref(),
                    Some(basis_of(plan.annotations.source)),
                    Some(&plan.annotations),
                    None,
                    None,
                );
                self.publish(&mut st, &ex, event, reported).await;
                self.honeytoken_events(&plan.annotations).await;
                Reply::Profile(Box::new(plan))
            }
            Outcome::Miss(miss) => {
                Metrics::inc(&metrics.misses);
                metrics.decoy(&self.ctx.conn.decoy_id, DecoyCounter::Miss);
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
                        self.publish(&mut st, &ex, event, reported).await;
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
                                let event = self.http_event(
                                    &ex,
                                    &presented,
                                    info.as_ref(),
                                    Some(Basis::Degraded),
                                    Some(&plan.annotations),
                                    Some(&miss),
                                    refusal.as_deref(),
                                );
                                self.publish(&mut st, &ex, event, reported).await;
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
                                self.publish(&mut st, &ex, event, reported).await;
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
        let outcome = self
            .inst
            .runtime
            .respond_with_extras(ex.view, &rctx, &extras)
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
