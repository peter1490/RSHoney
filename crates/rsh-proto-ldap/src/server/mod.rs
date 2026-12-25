//! The stream engine: framing, dispatch, reactions, responses.

mod bind;
mod checks;
mod computed;
mod control;
mod layer;
mod objects;
mod ops;
mod order;
mod persist;
mod plan;
mod record;
mod search;

pub(crate) use bind::refused_credential;
pub(crate) use record::{Holds, holds, unread_event};

use std::collections::{HashSet, VecDeque};
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use rsh_base::{BoxedIo, ConnInfo, Env, Io, SecurityContext, TokenExchange, random_array};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::ber::{self, BerError, Class, DecodeCtx, Deviation, Tag};
use crate::eval::{EntryView, Evaluator, Tri};
use crate::events::{AnomalyKind, EndReason, IdentityClass, LdapEvent, LdapHandler, LdapSummary};
use crate::filter::Filter;
use crate::msg::{
    self, Control, DecodeFailure, Decoded, LdapMessage, LdapResult, ProtocolOp, Surplus,
    SurplusSite, encode_message,
};
use crate::octets::Octets;
use crate::overlay::PrincipalView;
use crate::persona::{
    ClassPolicy, ControlKind, DecodePart, Delay, Diagnostic, LdapPersona, MatchedDn, MethodMatch,
    Outcome, PersonaError, Reaction, ResultSpec, Situation, TokenField, TransportMatch,
    expand_template,
};
use crate::positional::ParseFault;
use crate::store::DirectoryStore;
use crate::store::{Entry, EntryId};
use layer::Opened;

/// Why [`serve_connection`] could not start.
#[derive(Debug, thiserror::Error)]
pub enum LdapError {
    #[error(transparent)]
    Persona(#[from] PersonaError),
}

/// The text of the DN above `dn`, as written: what follows its first unescaped comma.
fn parent_of(dn: &str) -> String {
    let mut escaped = false;
    for (i, c) in dn.char_indices() {
        match c {
            ',' if !escaped => return dn.get(i + 1..).unwrap_or_default().to_owned(),
            '\\' => escaped = !escaped,
            _ => escaped = false,
        }
    }
    String::new()
}

/// The result code unavailableCriticalExtension (RFC 4511 appendix A).
const UNAVAILABLE_CRITICAL_EXTENSION: i64 = 12;

/// Serves one LDAP connection until it ends, and returns its summary.
///
/// `io` is the accepted stream (plain TCP for port 389 style decoys, or already TLS when the
/// caller terminates LDAPS and sets `conn.tls`). The persona is validated first. Every event
/// goes to `handler`; time and randomness come from `env`.
pub async fn serve_connection(
    io: impl Io,
    conn: ConnInfo,
    persona: Arc<LdapPersona>,
    handler: Arc<dyn LdapHandler>,
    env: Arc<dyn Env>,
) -> Result<LdapSummary, LdapError> {
    persona.validate()?;
    let compiled = Compiled::new(&persona, handler.as_ref(), env.now())?;
    let tls = conn.tls.is_some();
    let mut c = Conn {
        io: Some(Box::new(io)),
        conn,
        p: persona,
        h: handler,
        env,
        cp: compiled,
        inbuf: Vec::new(),
        queue: VecDeque::new(),
        eof: false,
        gone: None,
        muted: false,
        stalled: false,
        gathered: Vec::new(),
        waited: false,
        zero_cookie_given: false,
        identity: Identity::Anonymous,
        sasl: None,
        layer_possible: false,
        layer: None,
        next_layer: None,
        tls,
        implicit_tls: tls,
        pages: Vec::new(),
        cookie_counter: 0,
        bound_ndn: None,
        operation: control::Operation::default(),
        password_change: None,
        persist: Vec::new(),
        framing_lost: false,
        oversize: None,
        cut: None,
        template_counter: 0,
        classes: std::sync::OnceLock::new(),
        vlv_contexts: 0,
        summary: LdapSummary {
            tls,
            ..LdapSummary::default()
        },
        started: tokio::time::Instant::now(),
    };
    c.emit(LdapEvent::Connected { tls });
    let end = c.run().await;
    tracing::debug!(decoy = %c.conn.decoy_id, session = %c.conn.session_id, ?end, "ldap connection ended");
    c.summary.end = end;
    if let Some(mut io) = c.io.take() {
        let _ = tokio::time::timeout(Duration::from_secs(1), io.shutdown()).await;
    }
    Ok(c.summary)
}

/// Whether an attribute (by key) of an entry is kept from the identity.
type EntryRule = Box<dyn Fn(&str, &Entry) -> bool + Send + Sync>;

/// Persona parts parsed once per connection.
pub(crate) struct Compiled {
    pub state_rules: Vec<(Filter, Outcome, bool)>,
    pub privileged_filter: Option<Filter>,
    /// Indexed by [`class_index`].
    pub hidden_entries: [Option<Filter>; 3],
    pub hidden_attrs: [HashSet<String>; 3],
    /// Indexed by [`class_index`]: attributes shown only on the bound identity's own entry.
    pub self_only: [HashSet<String>; 3],
    pub never: HashSet<String>,
    /// `access.bare_entry_attribute`, by key.
    pub bare: Option<String>,
}

fn parse_filter(field: &str, f: &str) -> Result<Filter, PersonaError> {
    Filter::parse_str(f).map_err(|e| PersonaError {
        field: field.to_owned(),
        reason: e.to_string(),
    })
}

impl Compiled {
    fn new(p: &LdapPersona, h: &dyn LdapHandler, now: SystemTime) -> Result<Self, PersonaError> {
        let schema = h.directory().schema();
        let keys = |list: &[String]| -> HashSet<String> {
            list.iter().map(|a| schema.canonical(a)).collect()
        };
        let mut state_rules = Vec::new();
        for r in &p.bind.state_rules {
            // `{now_filetime}` is the time the connection started, as a Windows FILETIME.
            let filter = r
                .filter
                .replace("{now_filetime}", &crate::values::filetime(now).to_string());
            state_rules.push((
                parse_filter("bind.state_rules", &filter)?,
                r.outcome,
                r.requires_valid_password,
            ));
        }
        let privileged_filter = match &p.access.privileged_filter {
            Some(f) => Some(parse_filter("access.privileged_filter", f)?),
            None => None,
        };
        let classes = [
            &p.access.anonymous,
            &p.access.authenticated,
            &p.access.privileged,
        ];
        let mut hidden_entries: [Option<Filter>; 3] = [None, None, None];
        for (i, c) in classes.iter().enumerate() {
            if let (Some(f), Some(slot)) = (&c.hidden_entries, hidden_entries.get_mut(i)) {
                *slot = Some(parse_filter("access.hidden_entries", f)?);
            }
        }
        Ok(Self {
            state_rules,
            privileged_filter,
            hidden_entries,
            hidden_attrs: [
                keys(&p.access.anonymous.hidden_attributes),
                keys(&p.access.authenticated.hidden_attributes),
                keys(&p.access.privileged.hidden_attributes),
            ],
            self_only: [
                keys(&p.access.anonymous.self_only_attributes),
                keys(&p.access.authenticated.self_only_attributes),
                keys(&p.access.privileged.self_only_attributes),
            ],
            never: keys(&p.access.never_returned),
            bare: p
                .access
                .bare_entry_attribute
                .as_deref()
                .map(|a| schema.canonical(a)),
        })
    }
}

pub(crate) fn class_index(c: IdentityClass) -> usize {
    match c {
        IdentityClass::Anonymous => 0,
        IdentityClass::Authenticated => 1,
        IdentityClass::Privileged => 2,
    }
}

/// Who the connection is bound as.
#[derive(Clone, Debug)]
pub(crate) enum Identity {
    Anonymous,
    Bound {
        principal: String,
        dn: Option<String>,
        class: IdentityClass,
    },
}

impl Identity {
    pub fn class(&self) -> IdentityClass {
        match self {
            Identity::Anonymous => IdentityClass::Anonymous,
            Identity::Bound { class, .. } => *class,
        }
    }

    pub fn principal(&self) -> Option<&str> {
        match self {
            Identity::Anonymous => None,
            Identity::Bound { principal, .. } => Some(principal),
        }
    }
}

/// A multi-leg exchange in progress.
pub(crate) struct SaslState {
    pub key: String,
    pub exchange: Box<dyn TokenExchange>,
    pub legs: u32,
    pub layer: bool,
    pub field: TokenField,
}

/// State of a paged search between pages.
pub(crate) struct PageState {
    pub cookie: Vec<u8>,
    pub signature: u64,
    pub offset: usize,
    /// Position number of the last entry sent (entry-id cookies).
    pub last_id: Option<u64>,
}

/// Template variables of a result.
#[derive(Clone, Debug, Default)]
pub(crate) struct Tpl {
    pub dn: String,
    pub user: String,
    pub oid: String,
    pub attribute: String,
    pub mechanism: String,
    pub op: String,
    pub matched: String,
    /// What the persona may answer differently from the outcome alone, with the variables
    /// only its message has.
    pub situation: Option<Situation>,
    pub index: usize,
    pub class: String,
    pub other: String,
    pub change: &'static str,
    /// A value the message quotes.
    pub value: String,
    /// The persona's answer to a faulty control, ahead of the situation.
    pub fault: Option<Box<Diagnostic>>,
}

pub(crate) enum Incoming {
    Msg {
        decoded: Box<Decoded>,
        raw: Vec<u8>,
    },
    Bad {
        failure: DecodeFailure,
        raw: Vec<u8>,
    },
    Unframeable {
        error: BerError,
        raw: Vec<u8>,
    },
    Wrapped {
        raw: Vec<u8>,
    },
}

/// What interrupted a streaming search.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Interrupt {
    None,
    Abandoned,
    Stop,
}

pub(crate) struct Conn {
    io: Option<BoxedIo>,
    pub conn: ConnInfo,
    pub p: Arc<LdapPersona>,
    pub h: Arc<dyn LdapHandler>,
    pub env: Arc<dyn Env>,
    pub cp: Compiled,
    inbuf: Vec<u8>,
    queue: VecDeque<Incoming>,
    eof: bool,
    /// Set once the client takes nothing more.
    gone: Option<Gone>,
    /// The search being served was given up before it started: nothing is sent for it.
    pub(crate) muted: bool,
    /// The next message closes the connection ([`Reaction::Stall`]).
    pub(crate) stalled: bool,
    /// Messages of a response not written yet.
    gathered: Vec<u8>,
    /// The request being served had arrived before the one ahead of it was done with.
    waited: bool,
    /// A page size of 0 has been answered with the persona's cookie.
    pub(crate) zero_cookie_given: bool,
    pub identity: Identity,
    pub sasl: Option<SaslState>,
    pub layer_possible: bool,
    /// The security layer in place, when the mechanism gave the engine its context.
    layer: Option<layer::Layer>,
    /// The context of the bind being answered: it takes over after the response.
    pub(crate) next_layer: Option<Box<dyn SecurityContext>>,
    pub tls: bool,
    /// TLS from the first byte (not turned on by StartTLS).
    pub(crate) implicit_tls: bool,
    pub pages: Vec<PageState>,
    pub cookie_counter: u64,
    /// Normalised DN of the bound identity (its entry, or the bind name).
    pub bound_ndn: Option<String>,
    /// What the controls of the request being served change about it.
    pub(crate) operation: control::Operation,
    /// The entry of the password change being carried out, whose old password was right.
    pub(crate) password_change: Option<String>,
    /// Open persistent and synchronising searches.
    pub(crate) persist: Vec<persist::Persistent>,
    /// A message that does not decode, or bytes that frame none, were received: what
    /// follows cannot be cut into requests with certainty.
    pub(crate) framing_lost: bool,
    /// A request over the size limit still arriving
    /// (`malformed.oversized_read_up_to`).
    oversize: Option<Oversize>,
    /// The start of a request that a wrong declared length cut apart, gathered from what is
    /// consumed behind the cut.
    cut: Option<Vec<u8>>,
    /// Counter of persona BER templates on this connection.
    pub template_counter: u64,
    /// The classes of `search.class_schema`, read when a computed attribute first needs them.
    classes: std::sync::OnceLock<computed::ClassTable>,
    /// Virtual list view contexts named so far.
    vlv_contexts: u32,
    pub summary: LdapSummary,
    started: tokio::time::Instant,
}

/// A client that takes nothing more: what it had already sent is still read and
/// recorded, unanswered, within `connection.close_grace_ms` and `close_grace_bytes`.
struct Gone {
    /// How the connection ends.
    end: EndReason,
    until: tokio::time::Instant,
    left: usize,
}

/// What woke a wait for input.
enum Wake {
    Read(Result<io::Result<usize>, tokio::time::error::Elapsed>),
    Changed,
}

/// A stream that yields `prefix` before reading from `inner`.
struct PrefixedIo {
    prefix: Vec<u8>,
    pos: usize,
    inner: BoxedIo,
}

impl AsyncRead for PrefixedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let rest = self.prefix.get(self.pos..).unwrap_or_default();
            let n = rest.len().min(buf.remaining());
            buf.put_slice(rest.get(..n).unwrap_or_default());
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(crate) fn lossy(o: &[u8]) -> String {
    String::from_utf8_lossy(o).into_owned()
}

/// Response operation for a request tag.
fn response_for(tag: Option<Tag>, result: LdapResult) -> Option<ProtocolOp> {
    let n = match tag {
        Some(t) if t.class == Class::Application => t.number,
        _ => {
            return Some(ProtocolOp::ExtendedResponse {
                result,
                name: None,
                value: None,
            });
        }
    };
    Some(match n {
        0 => ProtocolOp::BindResponse {
            result,
            server_sasl_creds: None,
        },
        2 | 16 => return None,
        3 => ProtocolOp::SearchResultDone(result),
        6 => ProtocolOp::ModifyResponse(result),
        8 => ProtocolOp::AddResponse(result),
        10 => ProtocolOp::DelResponse(result),
        12 => ProtocolOp::ModifyDnResponse(result),
        14 => ProtocolOp::CompareResponse(result),
        _ => ProtocolOp::ExtendedResponse {
            result,
            name: None,
            value: None,
        },
    })
}

impl Conn {
    pub fn emit(&self, e: LdapEvent) {
        self.h.event(&self.conn, e);
    }

    pub fn anomaly(
        &mut self,
        kind: AnomalyKind,
        message_id: Option<i64>,
        detail: impl Into<String>,
        deviations: Vec<ber::Deviation>,
        raw: &[u8],
    ) {
        self.summary.anomalies = self.summary.anomalies.saturating_add(1);
        tracing::debug!(?kind, ?message_id, "ldap anomaly");
        let cap = self.p.limits.max_event_bytes;
        self.emit(LdapEvent::Anomaly {
            kind,
            message_id,
            detail: detail.into(),
            deviations,
            raw: Octets(raw.get(..raw.len().min(cap)).unwrap_or_default().to_vec()),
        });
    }

    pub fn class_policy(&self) -> &ClassPolicy {
        match self.identity.class() {
            IdentityClass::Anonymous => &self.p.access.anonymous,
            IdentityClass::Authenticated => &self.p.access.authenticated,
            IdentityClass::Privileged => &self.p.access.privileged,
        }
    }

    /// Whether canonical attribute `key` is hidden from the current identity.
    pub fn hidden_attr(&self, key: &str) -> bool {
        let key = key.split(';').next().unwrap_or_default();
        self.cp.never.contains(key)
            || self
                .cp
                .hidden_attrs
                .get(class_index(self.identity.class()))
                .is_some_and(|s| s.contains(key))
    }

    /// Whether canonical attribute `key` of the entry `ndn` is hidden from the current
    /// identity (class rules, then self-only attributes on other entries).
    pub fn hidden_attr_on(&self, key: &str, ndn: &str) -> bool {
        // Access rules are about types, their variants included.
        let key = key.split(';').next().unwrap_or_default();
        self.hidden_attr(key)
            || (self.self_only_keys().contains(key) && self.bound_ndn.as_deref() != Some(ndn))
    }

    /// Whether nothing of `entry` is shown to the current identity: it may list it, and
    /// read none of its attributes (`access.bare_entry_attribute`).
    pub fn is_bare(&self, entry: &Entry) -> bool {
        self.bare_key().is_some_and(|k| entry.get(k).is_some())
    }

    fn bare_key(&self) -> Option<&str> {
        if self.identity.class() == IdentityClass::Privileged {
            return None;
        }
        self.cp.bare.as_deref()
    }

    /// The hiding rule that depends on the entry, as an owned closure (for evaluators):
    /// self-only attributes on others' entries.
    pub fn entry_rule(&self) -> EntryRule {
        let self_only = self.self_only_keys();
        let bound = self.bound_ndn.clone();
        Box::new(move |k: &str, e: &Entry| {
            self_only.contains(k) && bound.as_deref() != Some(&*e.ndn)
        })
    }

    /// What a filter does not find on an entry the identity can only list: every attribute
    /// but the DN and the mark of a deleted entry, as though the entry had none.
    pub fn absent_rule(&self) -> EntryRule {
        let bare = self.bare_key().map(str::to_owned);
        let schema = self.h.directory().schema();
        let mut seen = vec![schema.canonical("distinguishedName")];
        seen.extend(self.p.controls.iter().filter_map(|c| match &c.kind {
            ControlKind::ShowDeleted { attribute } => Some(schema.canonical(attribute)),
            _ => None,
        }));
        Box::new(move |k: &str, e: &Entry| {
            bare.as_deref().is_some_and(|b| e.get(b).is_some()) && !seen.iter().any(|s| s == k)
        })
    }

    /// What a presence filter finds on such an entry all the same
    /// (`access.bare_entry_filterable`).
    pub fn present_anyway(&self) -> Vec<String> {
        let schema = self.h.directory().schema();
        let keys = &self.p.access.bare_entry_filterable;
        keys.iter().map(|a| schema.canonical(a)).collect()
    }

    /// Self-only attribute keys of the current class.
    pub fn self_only_keys(&self) -> HashSet<String> {
        self.cp
            .self_only
            .get(class_index(self.identity.class()))
            .cloned()
            .unwrap_or_default()
    }

    /// The class-level hiding rule as an owned closure (for evaluators).
    pub fn hidden_keys(&self) -> Box<dyn Fn(&str) -> bool + Send + Sync> {
        let never = self.cp.never.clone();
        let hidden = self
            .cp
            .hidden_attrs
            .get(class_index(self.identity.class()))
            .cloned()
            .unwrap_or_default();
        Box::new(move |k: &str| never.contains(k) || hidden.contains(k))
    }

    /// The result of outcome `o`.
    pub fn result(&self, o: Outcome, t: &Tpl) -> LdapResult {
        let Some(spec) = self.p.result(o) else {
            // Unreachable after validation; answer like a generic protocol failure.
            return LdapResult {
                code: 2,
                ..LdapResult::default()
            };
        };
        self.result_as(spec, t)
    }

    /// A result as `spec` words it.
    pub(super) fn result_as(&self, spec: &ResultSpec, t: &Tpl) -> LdapResult {
        let principal = self.identity.principal().unwrap_or_default().to_owned();
        let diagnostic = t
            .fault
            .as_deref()
            .or_else(|| t.situation.and_then(|s| self.p.diagnostics.get(&s)));
        let (result_code, message) = match diagnostic {
            Some(d) => (d.code.unwrap_or(spec.code), &d.message),
            None => (spec.code, &spec.message),
        };
        let index = t.index.to_string();
        let code = result_code.to_string();
        let vars = |n: &str| -> Option<String> {
            Some(match n {
                "dn" => t.dn.clone(),
                "parent" => parent_of(&t.dn),
                "user" => t.user.clone(),
                "oid" => t.oid.clone(),
                "attribute" => t.attribute.clone(),
                "mechanism" => t.mechanism.clone(),
                "op" => t.op.clone(),
                "code" => code.clone(),
                "index" => index.clone(),
                "class" => t.class.clone(),
                "other" => t.other.clone(),
                "change" => t.change.to_owned(),
                "value" => t.value.clone(),
                "principal" => principal.clone(),
                _ => return None,
            })
        };
        let mut message = expand_template(message, &vars);
        if let Some(note) = self.operation.note.as_ref().filter(|_| message.is_empty()) {
            message.clone_from(note);
        }
        LdapResult {
            code: result_code,
            matched_dn: Octets::from(match spec.matched_dn {
                _ if diagnostic.is_some_and(|d| d.no_matched_dn) => String::new(),
                MatchedDn::Empty => String::new(),
                MatchedDn::Closest => t.matched.clone(),
                MatchedDn::Request => t.dn.clone(),
            }),
            message: Octets::from(message),
            referral: spec.referral.as_ref().map(|urls| {
                urls.iter()
                    .map(|u| Octets::from(expand_template(u, &vars)))
                    .collect()
            }),
        }
    }

    /// Whether a write has failed: nothing is sent any more.
    pub(crate) fn gone(&self) -> bool {
        self.gone.is_some()
    }

    /// The client takes nothing more; the connection will end with `end`.
    fn peer_gone(&mut self, end: EndReason) {
        let c = &self.p.connection;
        let now = tokio::time::Instant::now();
        self.gone = Some(Gone {
            end,
            until: now
                .checked_add(Duration::from_millis(c.close_grace_ms))
                .unwrap_or(now),
            left: c.close_grace_bytes,
        });
    }

    /// How long the authentication policy may take: its own limit, and no longer than the
    /// connection or the time left to a client that is gone.
    pub(crate) fn policy_wait(&self) -> Duration {
        let c = &self.p.connection;
        let lifetime = Duration::from_secs(c.max_connection_secs);
        let mut wait = Duration::from_millis(c.auth_wait_ms)
            .min(lifetime.saturating_sub(self.started.elapsed()));
        if let Some(g) = &self.gone {
            wait = wait.min(
                g.until
                    .saturating_duration_since(tokio::time::Instant::now()),
            );
        }
        wait
    }

    /// Writes `message`. A failed write is not an error here: what the client had sent
    /// is still to be recorded (see [`Gone`]).
    async fn send(&mut self, message: &[u8]) -> Result<(), EndReason> {
        if self.gone() {
            return Ok(());
        }
        let sealed = match self.layer.as_mut() {
            Some(l) => l.seal(message).ok_or(EndReason::SaslLayer)?,
            None => message.into(),
        };
        let bytes: &[u8] = &sealed;
        let idle = Duration::from_secs(self.p.connection.idle_timeout_secs);
        let io = self.io.as_mut().ok_or(EndReason::Io {
            error: "stream gone".into(),
        })?;
        let fut = async move {
            io.write_all(bytes).await?;
            io.flush().await
        };
        match tokio::time::timeout(idle, fut).await {
            Err(_) => self.peer_gone(EndReason::IdleTimeout),
            Ok(Err(e)) => self.peer_gone(EndReason::Io {
                error: e.to_string(),
            }),
            Ok(Ok(())) => {
                self.summary.bytes_out = self.summary.bytes_out.saturating_add(bytes.len() as u64);
                self.summary.largest_write = self.summary.largest_write.max(bytes.len());
            }
        }
        Ok(())
    }

    pub async fn send_msg(
        &mut self,
        id: i64,
        op: ProtocolOp,
        controls: Option<Vec<Control>>,
    ) -> Result<(), EndReason> {
        if self.muted {
            return Ok(());
        }
        let op = match op {
            // `encoding.control_refusal_as_extended`: whatever the operation was.
            ProtocolOp::SearchResultDone(result)
            | ProtocolOp::ModifyResponse(result)
            | ProtocolOp::AddResponse(result)
            | ProtocolOp::DelResponse(result)
            | ProtocolOp::ModifyDnResponse(result)
            | ProtocolOp::CompareResponse(result)
            | ProtocolOp::BindResponse { result, .. }
            | ProtocolOp::ExtendedResponse { result, .. }
                if self.p.encoding.control_refusal_as_extended
                    && result.code == UNAVAILABLE_CRITICAL_EXTENSION
                    && result.message.0.is_empty() =>
            {
                ProtocolOp::ExtendedResponse {
                    result,
                    name: None,
                    value: None,
                }
            }
            op => op,
        };
        let m = LdapMessage {
            message_id: id,
            op,
            controls,
            trailing: Vec::new(),
            surplus: Vec::new(),
        };
        let more = matches!(
            m.op,
            ProtocolOp::SearchResultEntry(_)
                | ProtocolOp::SearchResultReference(_)
                | ProtocolOp::IntermediateResponse { .. }
        );
        let bytes = encode_message(&m, &self.p.encoding.lengths);
        let layered = self.layer.as_ref().is_some_and(layer::Layer::active);
        let room = if layered {
            self.p.sasl.response_buffer_bytes
        } else {
            self.p.encoding.write_gather_bytes
        };
        if room == 0 {
            return self.send(&bytes).await;
        }
        self.gathered.extend_from_slice(&bytes);
        // What is full leaves at once, wherever that cuts a message.
        while let Some(full) = self.full_buffer(room) {
            self.send(&full).await?;
        }
        if more {
            return Ok(());
        }
        self.send_gathered().await
    }

    /// The first `room` octets gathered, once there are that many.
    fn full_buffer(&mut self, room: usize) -> Option<Vec<u8>> {
        if self.gathered.len() < room {
            return None;
        }
        let rest = self.gathered.split_off(room);
        Some(std::mem::replace(&mut self.gathered, rest))
    }

    /// Writes what was gathered for the next write (or buffer of the security layer).
    async fn send_gathered(&mut self) -> Result<(), EndReason> {
        if self.gathered.is_empty() {
            return Ok(());
        }
        let bytes = std::mem::take(&mut self.gathered);
        self.send(&bytes).await
    }

    pub(crate) async fn send_notice_with(
        &mut self,
        o: Outcome,
        tpl: &Tpl,
    ) -> Result<(), EndReason> {
        let result = self.result(o, tpl);
        let name = self.p.malformed.notice_name.clone().map(Octets::from);
        self.send_msg(
            0,
            ProtocolOp::ExtendedResponse {
                result,
                name,
                value: None,
            },
            None,
        )
        .await
    }

    /// Applies a reaction; `Err` ends the connection with `end`.
    pub async fn react(
        &mut self,
        r: Reaction,
        id: Option<i64>,
        tag: Option<Tag>,
        t: &Tpl,
        end: EndReason,
    ) -> Result<(), EndReason> {
        match r {
            Reaction::Ignore => Ok(()),
            Reaction::Stall => {
                self.stalled = true;
                Ok(())
            }
            Reaction::Close => Err(end),
            Reaction::Notice { outcome } => {
                self.send_notice_with(outcome, t).await?;
                Err(end)
            }
            Reaction::NoticeTwice { outcome } => {
                self.send_notice_with(outcome, t).await?;
                self.send_notice_with(outcome, t).await?;
                Err(end)
            }
            Reaction::NoticeKept { outcome } => self.send_notice_with(outcome, t).await,
            Reaction::Respond {
                outcome,
                then_close,
            } => {
                match id {
                    Some(id) => {
                        let res = self.result(outcome, t);
                        if let Some(op) = response_for(tag, res) {
                            self.send_msg(id, op, None).await?;
                        }
                    }
                    None => self.send_notice_with(outcome, t).await?,
                }
                if then_close { Err(end) } else { Ok(()) }
            }
        }
    }

    /// Pads processing time up to a delay drawn from `d`.
    pub async fn pace(&mut self, d: Delay, t0: Duration) {
        // Nobody is there to time an answer.
        if d.max_ms == 0 || self.gone() {
            return;
        }
        let span = d.max_ms.saturating_sub(d.min_ms);
        let r = u64::from_le_bytes(random_array::<8>(self.env.as_ref()));
        let target = d.min_ms + if span > 0 { r % (span + 1) } else { 0 };
        let elapsed = self.env.monotonic().saturating_sub(t0);
        if let Some(rest) = Duration::from_millis(target).checked_sub(elapsed) {
            tokio::time::sleep(rest).await;
        }
    }

    /// An evaluator that computes constructed values as the principal with `view` sees
    /// them, with a request's step budget.
    pub(crate) fn seeing<'a>(
        &self,
        store: &'a dyn DirectoryStore,
        p: &'a LdapPersona,
        hidden: &'a (dyn Fn(&str) -> bool + Sync),
        view: Option<&'a PrincipalView>,
    ) -> Evaluator<'a> {
        Evaluator::new(
            store,
            &p.matching,
            hidden,
            self.env.now(),
            p.limits.max_filter_steps,
        )
        .with_overlay(view)
    }

    /// Whether the persona has an answer for `s`, and so wants the check behind it.
    pub(crate) fn enforces(&self, s: Situation) -> bool {
        self.p.diagnostics.contains_key(&s)
    }

    /// Evaluates `f` on an entry without access restrictions (persona rules).
    pub fn eval_plain(&self, f: &Filter, entry: &Entry, id: Option<EntryId>) -> bool {
        self.eval_seen(f, entry, id, None)
    }

    /// [`Conn::eval_plain`] over the directory as `view` shows it, its chains included.
    pub fn eval_seen(
        &self,
        f: &Filter,
        entry: &Entry,
        id: Option<EntryId>,
        view: Option<&PrincipalView>,
    ) -> bool {
        let h = Arc::clone(&self.h);
        let none = |_: &str| false;
        let ev = self.seeing(h.directory(), &self.p, &none, view);
        matches!(ev.eval(f, EntryView { entry, id }), Ok(Tri::True))
    }

    /// What is wrong with a ManageDsaIT control, where the persona checks it; `again`
    /// when the request carried one already.
    pub(crate) fn manage_dsa_it_fault(&self, c: &Control, again: bool) -> Option<Situation> {
        let fault = if c.value.is_some() {
            Situation::ManageDsaItValue
        } else if again {
            Situation::ManageDsaItRepeated
        } else {
            return None;
        };
        self.enforces(fault).then_some(fault)
    }

    /// The reaction to controls that break the message itself: trailing elements a server
    /// would read as the next control, or an assertion that is not a filter (a search
    /// answers that one in its own order).
    fn control_fault(
        &self,
        op: &ProtocolOp,
        controls: &[Control],
        surplus: &[Surplus],
    ) -> Option<(Reaction, Option<Situation>)> {
        let kind = |c: &Control| {
            let oid = lossy(&c.oid);
            self.p
                .controls
                .iter()
                .find(|s| s.oid == oid)
                .map(|s| &s.kind)
        };
        if let Some(r) = self.p.malformed.control_surplus
            && let Some(first) = surplus
                .iter()
                .filter(|s| {
                    s.elements
                        .first()
                        .is_some_and(|e| e.0.first() != Some(&0x30))
                })
                .filter_map(|s| match s.site {
                    SurplusSite::Control(i) => usize::try_from(i).ok(),
                    _ => None,
                })
                .min()
        {
            // A fault of an earlier control, or of this one, is answered first.
            let answered = controls
                .iter()
                .take(first.saturating_add(1))
                .any(|c| match kind(c) {
                    None => c.critical(),
                    Some(ControlKind::ManageDsaIt) => self.manage_dsa_it_fault(c, false).is_some(),
                    Some(_) => false,
                });
            if !answered {
                return Some((r, None));
            }
        }
        let r = self.p.malformed.assertion_value?;
        if matches!(op, ProtocolOp::SearchRequest(_)) {
            return None;
        }
        let ctx = DecodeCtx::new(self.p.limits.decode, self.p.tolerance);
        controls
            .iter()
            .filter(|c| kind(c) == Some(&ControlKind::Assertion))
            .find_map(|c| {
                match search::parse_assertion(c.value.as_ref().map(|v| v.0.as_slice()), &ctx) {
                    Err(search::AssertionFault::Undecodable) => Some((r, None)),
                    Err(search::AssertionFault::Read(f)) => Some((r, Situation::of_fault(f))),
                    _ => None,
                }
            })
    }

    /// The first security rule matching this bind, if any.
    pub fn security_covers_empty_passwords(&self) -> bool {
        self.p.security.iter().any(|r| {
            r.without_password
                && matches!(r.method, MethodMatch::Simple | MethodMatch::Any)
                && match r.transport {
                    TransportMatch::Any => true,
                    TransportMatch::Clear => !self.tls,
                    TransportMatch::Tls => self.tls,
                }
        })
    }

    pub fn security_rule(&self, method: MethodMatch) -> Option<Outcome> {
        self.p
            .security
            .iter()
            .find(|r| {
                let t = match r.transport {
                    TransportMatch::Any => true,
                    TransportMatch::Clear => !self.tls,
                    TransportMatch::Tls => self.tls,
                };
                let m = r.method == MethodMatch::Any || r.method == method;
                t && m
            })
            .map(|r| r.outcome)
    }

    // -----------------------------------------------------------------------------------------
    // Input
    // -----------------------------------------------------------------------------------------

    /// Takes what the client sent behind the request being served: the bytes as they
    /// arrived, and the requests they make.
    pub(super) fn take_pipelined(&mut self) -> (Vec<u8>, Vec<Incoming>) {
        let mut bytes = Vec::new();
        let mut held: Vec<Incoming> = self.queue.drain(..).collect();
        for incoming in &held {
            match incoming {
                Incoming::Msg { raw, .. }
                | Incoming::Bad { raw, .. }
                | Incoming::Unframeable { raw, .. }
                | Incoming::Wrapped { raw } => bytes.extend_from_slice(raw),
            }
        }
        let mut rest = std::mem::take(&mut self.inbuf);
        bytes.extend_from_slice(&rest);
        let cap = self.p.limits.max_event_bytes;
        let limits = self.decode_limits();
        // Every whole request is told apart, whatever their number: a password must not
        // depend on what stands before it.
        let mut at = 0;
        while let Some((mut incoming, used)) = frame_at(
            rest.get(at..).unwrap_or_default(),
            limits,
            self.p.tolerance,
            cap,
        ) {
            let end = at.saturating_add(used);
            self.consumed(&mut incoming, rest.get(at..end).unwrap_or_default());
            held.push(incoming);
            at = end;
        }
        rest.drain(..at.min(rest.len()));
        if !rest.is_empty() {
            held.push(Incoming::Wrapped { raw: rest });
        }
        (bytes, held)
    }

    /// Records what was received and will not be served, however the connection ends:
    /// every whole request, then the piece of one that is left.
    async fn record_rest(&mut self) {
        while let Some(incoming) = self.queue.pop_front() {
            self.record_unserved(incoming);
        }
        // What the transport has already delivered is read too, without waiting for more.
        let mut left = self
            .gone
            .as_ref()
            .map_or(self.p.connection.close_grace_bytes, |g| g.left);
        while !self.eof && left > 0 {
            let Some(n) = self.read_available().await else {
                break;
            };
            left = left.saturating_sub(n);
            // Behind a security layer each buffer is opened as it comes.
            if self.layer.is_some() {
                self.record_whole();
            }
        }
        // A request being dropped that never came whole.
        self.drop_oversize(self.p.limits.max_event_bytes);
        if let Some(over) = self.oversize.take() {
            self.record_unserved(Incoming::Wrapped { raw: over.head });
        }
        self.record_whole();
        let mut raw = self
            .layer
            .as_mut()
            .map(|l| std::mem::take(&mut l.plain))
            .unwrap_or_default();
        raw.append(&mut self.inbuf);
        let taken = self.follow_cut(&raw);
        raw.drain(..taken.min(raw.len()));
        // A request cut apart that never came whole is recorded as far as it did.
        if let Some(partial) = self.cut.take() {
            self.record_unserved(Incoming::Wrapped { raw: partial });
        }
        if !raw.is_empty() {
            self.request_anomaly(
                AnomalyKind::Unframeable,
                None,
                "connection closed inside a message",
                Vec::new(),
                &raw,
                true,
            );
        }
    }

    /// Records the whole requests at the start of the input, once nothing more is read.
    /// Garbage that declared more than what came is cut at the request behind it.
    fn record_whole(&mut self) {
        if self.layer.is_some() {
            while let Some(incoming) = self.try_frame() {
                self.record_unserved(incoming);
            }
            return;
        }
        let input = std::mem::take(&mut self.inbuf);
        let cap = self.p.limits.max_event_bytes;
        let limits = self.decode_limits();
        // One pass: the input can be large, and made of many small things.
        let mut at = 0;
        loop {
            let rest = input.get(at..).unwrap_or_default();
            if let Some((mut incoming, used)) = frame_at(rest, limits, self.p.tolerance, cap) {
                self.consumed(&mut incoming, rest.get(..used).unwrap_or_default());
                self.record_unserved(incoming);
                at = at.saturating_add(used);
                continue;
            }
            if rest.first().is_none_or(|b| *b == 0x30) {
                break;
            }
            let end = record::garbage_end(rest);
            let Some(garbage) = rest.get(..end).filter(|_| end < rest.len()) else {
                break;
            };
            let mut incoming = Incoming::Wrapped {
                raw: garbage.to_vec(),
            };
            self.consumed(&mut incoming, garbage);
            self.record_unserved(incoming);
            at = at.saturating_add(end);
        }
        self.inbuf = input.get(at..).unwrap_or_default().to_vec();
    }

    /// Records one thing received and not served: a request by the event of its
    /// operation, anything else by an anomaly, which quotes it only where it can hold no
    /// secret and is not the tail of a request cut apart.
    fn record_unserved(&mut self, incoming: Incoming) {
        match incoming {
            Incoming::Msg { .. } => {
                self.record_dropped(vec![incoming]);
            }
            Incoming::Bad { raw, .. }
            | Incoming::Unframeable { raw, .. }
            | Incoming::Wrapped { raw } => {
                self.framing_lost |= raw.first() != Some(&0x30);
                self.request_anomaly(
                    AnomalyKind::Unframeable,
                    None,
                    "received and not served",
                    Vec::new(),
                    &raw,
                    true,
                );
                self.framing_lost = true;
            }
        }
    }

    /// Takes account of `bytes`, consumed from the stream as `incoming`: what of them
    /// belongs to a request cut apart before is left out of what `incoming` records, and a
    /// request that `incoming` itself cuts apart is noted.
    fn consumed(&mut self, incoming: &mut Incoming, bytes: &[u8]) {
        let taken = self.follow_cut(bytes);
        let raw = match incoming {
            // A length that takes in whole requests too many: they are recorded as
            // themselves.
            Incoming::Msg { decoded, raw } => {
                let after = &decoded.message.trailing;
                if after.iter().any(|t| record::is_request(t.as_bytes())) {
                    let length: usize = after.iter().map(|t| t.as_bytes().len()).sum();
                    raw.truncate(raw.len().saturating_sub(length));
                    for element in after {
                        if record::is_request(element.as_bytes()) {
                            self.record_cut(element.as_bytes().to_vec());
                        }
                    }
                }
                return;
            }
            Incoming::Bad { raw, .. } => raw,
            Incoming::Unframeable { raw, .. } | Incoming::Wrapped { raw } => {
                raw.drain(..taken.min(raw.len()));
                return;
            }
        };
        if taken > 0 {
            raw.drain(..taken.min(raw.len()));
            return;
        }
        let max = self.decode_limits().max_message_bytes;
        if self.cut.is_none()
            && let Some(found) = record::cut_apart(raw, max)
        {
            raw.truncate(found.keep);
            self.cut = Some(found.bytes);
        }
    }

    /// Adds `consumed` to the request cut apart, if there is one, and records it once it is
    /// whole. Returns how much of `consumed` it took.
    fn follow_cut(&mut self, consumed: &[u8]) -> usize {
        let Some(mut bytes) = self.cut.take() else {
            return 0;
        };
        let held = bytes.len();
        let max = self.decode_limits().max_message_bytes;
        let room = max.saturating_sub(held);
        bytes.extend_from_slice(consumed.get(..consumed.len().min(room)).unwrap_or_default());
        match record::whole_length(&bytes) {
            Some(Some(length)) if length <= bytes.len() => {
                bytes.truncate(length);
                self.record_cut(bytes);
                length.saturating_sub(held)
            }
            Some(length) if length.is_none_or(|n| n <= max) => {
                let taken = bytes.len().saturating_sub(held);
                self.cut = Some(bytes);
                taken
            }
            // No request after all: what was held back is recorded as bytes not served,
            // and what was consumed now stays with what consumed it.
            _ => {
                bytes.truncate(held);
                self.record_unserved(Incoming::Wrapped { raw: bytes });
                0
            }
        }
    }

    /// Records a request put together from the two sides of a cut: received and not served.
    fn record_cut(&mut self, bytes: Vec<u8>) {
        let incoming = match msg::decode_message(&bytes, self.decode_limits(), self.p.tolerance) {
            Ok(d) => Incoming::Msg {
                decoded: Box::new(d),
                raw: bytes,
            },
            Err(_) => Incoming::Wrapped { raw: bytes },
        };
        self.record_unserved(incoming);
    }

    fn try_frame(&mut self) -> Option<Incoming> {
        let (mut incoming, bytes) = self.next_frame()?;
        self.consumed(&mut incoming, &bytes);
        Some(incoming)
    }

    /// The next message of the input, and the bytes consumed for it.
    fn next_frame(&mut self) -> Option<(Incoming, Vec<u8>)> {
        let cap = self.p.limits.max_event_bytes;
        let limits = self.decode_limits();
        let tolerance = self.p.tolerance;
        if let Some(layer) = self.layer.as_mut() {
            loop {
                if let Some(framed) = frame(&mut layer.plain, limits, tolerance, cap) {
                    return Some(framed);
                }
                if !layer.reads(&self.inbuf) {
                    break;
                }
                match layer.open(&mut self.inbuf, limits.max_message_bytes, cap) {
                    Opened::Buffer => {}
                    Opened::More => return None,
                    Opened::Bad(raw) => return Some((Incoming::Wrapped { raw }, Vec::new())),
                }
            }
        } else if self.layer_possible && self.inbuf.first().is_some_and(|b| *b != 0x30) {
            // A layer was negotiated by a mechanism that gave no context.
            let raw = self
                .inbuf
                .get(..self.inbuf.len().min(cap))
                .unwrap_or_default()
                .to_vec();
            let consumed = std::mem::take(&mut self.inbuf);
            return Some((Incoming::Wrapped { raw }, consumed));
        }
        if let Some(bound) = self.p.malformed.oversized_read_up_to {
            return self.frame_oversized(bound, limits, tolerance, cap);
        }
        frame(&mut self.inbuf, limits, tolerance, cap)
    }

    /// As [`frame`], for a persona that reads a request over its size limit to its end
    /// before judging it: what arrives of one is dropped, so it takes no memory.
    fn frame_oversized(
        &mut self,
        bound: usize,
        limits: ber::DecodeLimits,
        tolerance: ber::Tolerance,
        cap: usize,
    ) -> Option<(Incoming, Vec<u8>)> {
        if self.oversize.is_none() {
            let total = declared_length(&self.inbuf)?;
            if total <= limits.max_message_bytes || total > bound {
                return frame(&mut self.inbuf, limits, tolerance, cap);
            }
            self.oversize = Some(Oversize {
                left: total,
                head: Vec::new(),
                declared: total,
            });
        }
        self.drop_oversize(cap);
        if self.oversize.as_ref()?.left > 0 {
            return None;
        }
        let over = self.oversize.take()?;
        let error = BerError::TooLarge {
            declared: over.declared,
            limit: limits.max_message_bytes,
        };
        let incoming = Incoming::Unframeable {
            error,
            raw: over.head,
        };
        Some((incoming, Vec::new()))
    }

    /// Drops what has arrived of a request over the size limit, keeping its first bytes.
    fn drop_oversize(&mut self, cap: usize) {
        let Some(over) = self.oversize.as_mut() else {
            return;
        };
        let n = over.left.min(self.inbuf.len());
        let keep = cap.saturating_sub(over.head.len()).min(n);
        over.head
            .extend_from_slice(self.inbuf.get(..keep).unwrap_or_default());
        self.inbuf.drain(..n);
        over.left = over.left.saturating_sub(n);
    }

    /// The layer of the bind just answered takes over.
    pub(crate) fn install_layer(&mut self) {
        if let Some(context) = self.next_layer.take() {
            let plain = self.p.sasl.plain_until_first_buffer;
            self.layer = Some(layer::Layer::replacing(context, self.layer.take(), plain));
        }
    }

    /// Decode limits for the next message: the bound size limit applies once bound.
    fn decode_limits(&self) -> ber::DecodeLimits {
        let mut l = self.p.limits.decode;
        if let (Some(n), Identity::Bound { .. }) = (
            self.p.limits.max_message_bytes_authenticated,
            &self.identity,
        ) {
            l.max_message_bytes = n;
        }
        l
    }

    async fn read_more(&mut self) -> Result<(), EndReason> {
        // Nothing stays gathered while the server waits.
        self.send_gathered().await?;
        if self.gone.is_some() {
            self.read_the_rest().await;
            return Ok(());
        }
        let lifetime = Duration::from_secs(self.p.connection.max_connection_secs);
        let remaining = lifetime
            .checked_sub(self.started.elapsed())
            .ok_or(EndReason::LifetimeExceeded)?;
        let idle = Duration::from_secs(self.p.connection.idle_timeout_secs);
        let wait = idle.min(remaining);
        let h = Arc::clone(&self.h);
        let watched = match (h.overlay(), self.overlay_key()) {
            (Some(o), Some(key)) if !self.persist.is_empty() => Some((o, key)),
            _ => None,
        };
        let wake = {
            let io = self.io.as_mut().ok_or(EndReason::Io {
                error: "stream gone".into(),
            })?;
            self.inbuf.reserve(16 * 1024);
            let read = tokio::time::timeout(wait, io.read_buf(&mut self.inbuf));
            match &watched {
                Some((overlay, key)) => {
                    let changed = overlay.changed();
                    tokio::pin!(changed);
                    changed.as_mut().enable();
                    let seen = self.persist.iter().map(|p| p.seen).min().unwrap_or(0);
                    if overlay.seq(key) > seen {
                        Wake::Changed
                    } else {
                        tokio::select! {
                            r = read => Wake::Read(r),
                            _ = changed => Wake::Changed,
                        }
                    }
                }
                None => Wake::Read(read.await),
            }
        };
        let r = match wake {
            Wake::Changed => return self.push_persistent().await,
            Wake::Read(r) => r,
        };
        match r {
            Err(_) => {
                if wait < idle {
                    return Err(EndReason::LifetimeExceeded);
                }
                let r = self.p.connection.idle_reaction;
                self.react(r, None, None, &Tpl::default(), EndReason::IdleTimeout)
                    .await?;
                Err(EndReason::IdleTimeout)
            }
            Ok(Ok(0)) => {
                self.eof = true;
                Ok(())
            }
            Ok(Ok(n)) => {
                self.summary.bytes_in = self.summary.bytes_in.saturating_add(n as u64);
                Ok(())
            }
            Ok(Err(e)) => Err(EndReason::Io {
                error: e.to_string(),
            }),
        }
    }

    /// Reads what the client had sent before it stopped taking answers.
    async fn read_the_rest(&mut self) {
        let (Some(gone), Some(io)) = (self.gone.as_mut(), self.io.as_mut()) else {
            self.eof = true;
            return;
        };
        if gone.left == 0 {
            self.eof = true;
            return;
        }
        self.inbuf.reserve(16 * 1024);
        match tokio::time::timeout_at(gone.until, io.read_buf(&mut self.inbuf)).await {
            Ok(Ok(n)) if n > 0 => {
                gone.left = gone.left.saturating_sub(n);
                self.summary.bytes_in = self.summary.bytes_in.saturating_add(n as u64);
            }
            _ => self.eof = true,
        }
    }

    async fn next_incoming(&mut self) -> Result<Option<Incoming>, EndReason> {
        // Whether the next message was already here, behind the one just served.
        self.waited = true;
        loop {
            // Out of time to serve a client that is gone: the rest is only recorded.
            if self
                .gone
                .as_ref()
                .is_some_and(|g| tokio::time::Instant::now() >= g.until)
            {
                return Ok(None);
            }
            if let Some(i) = self.queue.pop_front() {
                return Ok(Some(i));
            }
            if let Some(i) = self.try_frame() {
                return Ok(Some(i));
            }
            if self.eof {
                return Ok(None);
            }
            self.read_more().await?;
            self.waited = false;
        }
    }

    /// Reads what is available without waiting and frames it into the queue, within
    /// `connection.max_read_ahead` messages.
    async fn read_ahead(&mut self) {
        let max = self.p.connection.max_read_ahead as usize;
        while !self.eof
            && self.queue.len() < max
            && self.inbuf.len() < self.decode_limits().max_message_bytes
        {
            // What is read for a client that is gone counts against its allowance.
            if let Some(g) = &self.gone
                && (g.left == 0 || tokio::time::Instant::now() >= g.until)
            {
                break;
            }
            let Some(n) = self.read_available().await else {
                break;
            };
            if let Some(g) = self.gone.as_mut() {
                g.left = g.left.saturating_sub(n);
            }
            while self.queue.len() < max {
                match self.try_frame() {
                    Some(i) => self.queue.push_back(i),
                    None => break,
                }
            }
        }
        while self.queue.len() < max {
            match self.try_frame() {
                Some(i) => self.queue.push_back(i),
                None => break,
            }
        }
    }

    /// Appends what the transport has ready, without waiting. `None` when there is
    /// nothing now; the end of the stream counts as `Some(0)` and sets `eof`.
    async fn read_available(&mut self) -> Option<usize> {
        let io = self.io.as_mut()?;
        let mut tmp = [0u8; 4096];
        let res = poll_fn(|cx| {
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut *io).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => Poll::Ready(Some(Ok(rb.filled().len()))),
                Poll::Ready(Err(e)) => Poll::Ready(Some(Err(e))),
                Poll::Pending => Poll::Ready(None),
            }
        })
        .await;
        match res? {
            Ok(0) | Err(_) => {
                self.eof = true;
                Some(0)
            }
            Ok(n) => {
                self.summary.bytes_in = self.summary.bytes_in.saturating_add(n as u64);
                self.inbuf
                    .extend_from_slice(tmp.get(..n).unwrap_or_default());
                Some(n)
            }
        }
    }

    /// Whether the client has already sent an unbind or a bind behind the request about to
    /// be served, which gives it up (RFC 4511 §4.2.1: outstanding operations are
    /// abandoned).
    async fn superseded(&mut self) -> bool {
        self.read_ahead().await;
        self.queue.iter().any(|inc| {
            matches!(
                inc,
                Incoming::Msg { decoded, .. }
                    if matches!(
                        decoded.message.op,
                        ProtocolOp::UnbindRequest | ProtocolOp::BindRequest(_)
                    )
            )
        })
    }

    /// Reads what is available without waiting, frames it into the queue, and reports
    /// whether the client abandoned `target` or asked to stop (unbind, close).
    pub async fn poll_interrupt(&mut self, target: i64) -> Interrupt {
        self.read_ahead().await;
        if self.eof && self.inbuf.is_empty() && self.queue.is_empty() {
            return Interrupt::Stop;
        }
        let mut found = None;
        for (i, inc) in self.queue.iter().enumerate() {
            if let Incoming::Msg { decoded, .. } = inc {
                match decoded.message.op {
                    ProtocolOp::AbandonRequest(t) if t == target => {
                        found = Some((i, decoded.message.message_id, true));
                        break;
                    }
                    ProtocolOp::UnbindRequest => {
                        found = Some((i, decoded.message.message_id, false));
                        break;
                    }
                    _ => {}
                }
            }
        }
        match found {
            Some((i, id, true)) => {
                let _ = self.queue.remove(i);
                self.summary.messages = self.summary.messages.saturating_add(1);
                self.emit(LdapEvent::Abandon {
                    message_id: id,
                    target,
                    effective: true,
                });
                Interrupt::Abandoned
            }
            Some((_, _, false)) => Interrupt::Stop,
            None => Interrupt::None,
        }
    }

    // -----------------------------------------------------------------------------------------
    // Dispatch
    // -----------------------------------------------------------------------------------------

    async fn run(&mut self) -> EndReason {
        let end = self.serve_requests().await;
        self.record_rest().await;
        // A failed write is how the connection ended, whatever was read afterwards.
        self.gone.take().map_or(end, |g| g.end)
    }

    async fn serve_requests(&mut self) -> EndReason {
        loop {
            let inc = match self.next_incoming().await {
                Ok(Some(i)) => i,
                Ok(None) => return EndReason::ClientClosed,
                Err(e) => return e,
            };
            if let Err(e) = self.handle(inc).await {
                return e;
            }
            // Requests sent in one go are already here: without this, a worker would serve
            // all of them before it turns to another connection.
            tokio::task::yield_now().await;
            if !self.persist.is_empty()
                && !self.gone()
                && let Err(e) = self.push_persistent().await
            {
                return e;
            }
        }
    }

    async fn handle(&mut self, inc: Incoming) -> Result<(), EndReason> {
        match inc {
            Incoming::Msg { decoded, raw } => {
                self.summary.messages = self.summary.messages.saturating_add(1);
                let id = decoded.message.message_id;
                let tag = op_tag(&decoded.message.op);
                let over = self.summary.messages > self.p.connection.max_operations;
                if over || self.stalled {
                    let r = if over {
                        self.p.connection.over_operations
                    } else {
                        Reaction::Close
                    };
                    let controls = decoded.message.controls.unwrap_or_default();
                    self.record_refused(
                        id,
                        decoded.message.op,
                        &controls,
                        decoded.filter_raw,
                        &raw,
                        record::outcome_of(r),
                    );
                    let end = if over {
                        EndReason::MaxOperations
                    } else {
                        EndReason::Malformed
                    };
                    return self.react(r, Some(id), tag, &Tpl::default(), end).await;
                }
                if !decoded.deviations.is_empty() {
                    self.request_anomaly(
                        AnomalyKind::BerDeviation,
                        Some(id),
                        "tolerated BER deviation",
                        decoded.deviations.clone(),
                        &raw,
                        false,
                    );
                }
                if self.sasl.is_some() && !matches!(decoded.message.op, ProtocolOp::BindRequest(_))
                {
                    self.sasl = None;
                    self.anomaly(
                        AnomalyKind::BindInterrupted,
                        Some(id),
                        decoded.message.op.name(),
                        Vec::new(),
                        &[],
                    );
                }
                self.muted = self.p.connection.cancels_waiting
                    && self.waited
                    && matches!(decoded.message.op, ProtocolOp::SearchRequest(_))
                    && self.superseded().await;
                let served = self.dispatch(*decoded, raw).await;
                self.muted = false;
                served
            }
            Incoming::Bad { failure, raw } => {
                let by_part = failure.part.and_then(|pt| {
                    self.p
                        .malformed
                        .bad_parts
                        .iter()
                        .find(|r| {
                            r.part == pt
                                && r.operation
                                    .is_none_or(|n| failure.op_tag.is_some_and(|t| t.number == n))
                        })
                        .map(|r| r.reaction)
                });
                let (kind, reaction) = match (&failure.error, failure.message_id) {
                    (
                        BerError::Limit { .. } | BerError::TooManyElements | BerError::TooDeep,
                        Some(_),
                    ) => (AnomalyKind::LimitExceeded, self.p.malformed.limit_exceeded),
                    (_, None) => (
                        AnomalyKind::BadEnvelope,
                        self.p
                            .malformed
                            .bad_envelope
                            .unwrap_or(self.p.malformed.undecodable),
                    ),
                    (_, Some(_)) => (
                        AnomalyKind::BadOperation,
                        by_part.unwrap_or(self.p.malformed.bad_operation),
                    ),
                };
                self.request_anomaly(
                    kind,
                    failure.message_id,
                    &failure.error.to_string(),
                    failure.deviations.clone(),
                    &raw,
                    true,
                );
                // Its length may have been wrong: what follows is not certain either.
                self.framing_lost = !matches!(reaction, Reaction::NoticeKept { .. });
                self.react(
                    reaction,
                    failure.message_id,
                    failure.op_tag,
                    &Tpl::default(),
                    EndReason::Malformed,
                )
                .await
            }
            Incoming::Unframeable { error, raw } => {
                let (kind, reaction) = match error {
                    BerError::TooLarge { .. } => {
                        (AnomalyKind::Oversized, self.p.malformed.oversized)
                    }
                    _ => (AnomalyKind::Unframeable, self.p.malformed.undecodable),
                };
                self.request_anomaly(kind, None, &error.to_string(), Vec::new(), &raw, true);
                self.framing_lost = true;
                self.react(reaction, None, None, &Tpl::default(), EndReason::Malformed)
                    .await?;
                // Framing is lost: the stream cannot continue.
                Err(EndReason::Malformed)
            }
            Incoming::Wrapped { raw } => {
                self.request_anomaly(
                    AnomalyKind::SaslWrappedTraffic,
                    None,
                    "SASL security layer traffic",
                    Vec::new(),
                    &raw,
                    true,
                );
                let r = self.p.sasl.on_wrapped_traffic;
                self.react(r, None, None, &Tpl::default(), EndReason::SaslLayer)
                    .await?;
                Err(EndReason::SaslLayer)
            }
        }
    }

    async fn dispatch(&mut self, d: Decoded, raw: Vec<u8>) -> Result<(), EndReason> {
        let Decoded {
            message,
            filter_raw,
            fault,
            deviations,
        } = d;
        let id = message.message_id;
        let tag = op_tag(&message.op);
        // A request read positionally that stops the reading: its fields are judged first.
        if let Some(fault) = fault
            && let ProtocolOp::SearchRequest(search) = &message.op
            && self.search_field_fault(search).is_none()
        {
            return self
                .unreadable_search(id, tag, fault, deviations, &raw)
                .await;
        }
        let controls = message.controls.unwrap_or_default();
        if let Some((r, situation)) = self.control_fault(&message.op, &controls, &message.surplus) {
            let outcome = record::outcome_of(r);
            self.record_refused(id, message.op, &controls, filter_raw, &raw, outcome);
            let tpl = Tpl {
                situation,
                ..Tpl::default()
            };
            return self
                .react(r, Some(id), tag, &tpl, EndReason::Malformed)
                .await;
        }
        let served = self
            .serve(message.op, id, tag, controls, filter_raw, raw)
            .await;
        self.end_operation();
        served
    }

    /// Answers a search whose filter or attribute selection does not read.
    async fn unreadable_search(
        &mut self,
        id: i64,
        tag: Option<Tag>,
        fault: ParseFault,
        deviations: Vec<Deviation>,
        raw: &[u8],
    ) -> Result<(), EndReason> {
        let part = match fault {
            ParseFault::Attributes => DecodePart::SearchAttributes,
            _ => DecodePart::SearchFilter,
        };
        let reaction = self
            .p
            .malformed
            .bad_parts
            .iter()
            .find(|r| r.part == part)
            .map_or(self.p.malformed.bad_operation, |r| r.reaction);
        self.request_anomaly(
            AnomalyKind::BadOperation,
            Some(id),
            &format!("search request does not read: {fault:?}"),
            deviations,
            raw,
            true,
        );
        // Its length may have been wrong: what follows is not certain either.
        self.framing_lost = true;
        let tpl = Tpl {
            situation: Situation::of_fault(fault),
            ..Tpl::default()
        };
        self.react(reaction, Some(id), tag, &tpl, EndReason::Malformed)
            .await
    }

    async fn serve(
        &mut self,
        op: ProtocolOp,
        id: i64,
        tag: Option<Tag>,
        controls: Vec<Control>,
        filter_raw: Option<Vec<u8>>,
        raw: Vec<u8>,
    ) -> Result<(), EndReason> {
        match op {
            ProtocolOp::BindRequest(b) => self.bind(id, b, &controls).await,
            ProtocolOp::UnbindRequest => {
                self.emit(LdapEvent::Unbind { message_id: id });
                Err(EndReason::Unbind)
            }
            ProtocolOp::SearchRequest(s) => {
                self.search(id, s, controls, filter_raw.unwrap_or_default())
                    .await
            }
            op @ (ProtocolOp::AddRequest(_)
            | ProtocolOp::ModifyRequest(_)
            | ProtocolOp::DelRequest(_)
            | ProtocolOp::ModifyDnRequest(_)) => self.write(id, op, &controls).await,
            ProtocolOp::CompareRequest(c) => self.compare(id, c, &controls).await,
            ProtocolOp::AbandonRequest(target) => {
                let effective = self.end_persistent(target, None).await?;
                self.emit(LdapEvent::Abandon {
                    message_id: id,
                    target,
                    effective,
                });
                Ok(())
            }
            ProtocolOp::ExtendedRequest { name, value } => {
                self.extended(id, name, value, &controls).await
            }
            ProtocolOp::Unknown { tag: t, .. } => {
                self.request_anomaly(
                    AnomalyKind::UnknownOperation,
                    Some(id),
                    &t.to_string(),
                    Vec::new(),
                    &raw,
                    true,
                );
                let r = self.p.malformed.unknown_operation;
                self.react(r, Some(id), Some(t), &Tpl::default(), EndReason::Malformed)
                    .await
            }
            other => {
                self.request_anomaly(
                    AnomalyKind::ResponseFromClient,
                    Some(id),
                    other.name(),
                    Vec::new(),
                    &raw,
                    true,
                );
                let r = self.p.malformed.response_from_client;
                self.react(r, Some(id), tag, &Tpl::default(), EndReason::Malformed)
                    .await
            }
        }
    }
}

/// Tag of the protocolOp as it would be encoded.
fn op_tag(op: &ProtocolOp) -> Option<Tag> {
    let n = match op {
        ProtocolOp::BindRequest(_) => 0,
        ProtocolOp::BindResponse { .. } => 1,
        ProtocolOp::UnbindRequest => 2,
        ProtocolOp::SearchRequest(_) => 3,
        ProtocolOp::SearchResultEntry(_) => 4,
        ProtocolOp::SearchResultDone(_) => 5,
        ProtocolOp::ModifyRequest(_) => 6,
        ProtocolOp::ModifyResponse(_) => 7,
        ProtocolOp::AddRequest(_) => 8,
        ProtocolOp::AddResponse(_) => 9,
        ProtocolOp::DelRequest(_) => 10,
        ProtocolOp::DelResponse(_) => 11,
        ProtocolOp::ModifyDnRequest(_) => 12,
        ProtocolOp::ModifyDnResponse(_) => 13,
        ProtocolOp::CompareRequest(_) => 14,
        ProtocolOp::CompareResponse(_) => 15,
        ProtocolOp::AbandonRequest(_) => 16,
        ProtocolOp::SearchResultReference(_) => 19,
        ProtocolOp::ExtendedRequest { .. } => 23,
        ProtocolOp::ExtendedResponse { .. } => 24,
        ProtocolOp::IntermediateResponse { .. } => 25,
        ProtocolOp::Unknown { tag, .. } => return Some(*tag),
    };
    Some(Tag::app(
        n,
        !matches!(
            op,
            ProtocolOp::UnbindRequest | ProtocolOp::AbandonRequest(_)
        ),
    ))
}

/// The next message at the start of `buf`, once it is whole, taken out of it.
/// A request being dropped as it arrives.
struct Oversize {
    /// Bytes of it still to come.
    left: usize,
    /// Its first bytes, for the event.
    head: Vec<u8>,
    declared: usize,
}

/// The whole length a `SEQUENCE` header at the start of `buf` declares, header included;
/// `None` while the header is incomplete, `Some(0)` where it is not one of a definite length.
fn declared_length(buf: &[u8]) -> Option<usize> {
    let (&tag, rest) = buf.split_first()?;
    if tag != 0x30 {
        return Some(0);
    }
    let (&first, rest) = rest.split_first()?;
    if first == 0x80 {
        return Some(0);
    }
    if first < 0x80 {
        return Some(usize::from(first).saturating_add(2));
    }
    let octets = usize::from(first & 0x7f);
    if octets > 4 {
        return Some(0);
    }
    let length = rest.get(..octets)?;
    let length = length.iter().fold(0usize, |n, &b| {
        n.saturating_mul(256).saturating_add(usize::from(b))
    });
    Some(length.saturating_add(octets).saturating_add(2))
}

fn frame(
    buf: &mut Vec<u8>,
    limits: ber::DecodeLimits,
    tolerance: ber::Tolerance,
    cap: usize,
) -> Option<(Incoming, Vec<u8>)> {
    let (incoming, used) = frame_at(buf, limits, tolerance, cap)?;
    let consumed = buf.drain(..used.min(buf.len())).collect();
    Some((incoming, consumed))
}

/// The next message at the start of `buf`, once it is whole, and its length. Bytes that
/// frame nothing are taken whole (the event keeps the first `cap`).
fn frame_at(
    buf: &[u8],
    limits: ber::DecodeLimits,
    tolerance: ber::Tolerance,
    cap: usize,
) -> Option<(Incoming, usize)> {
    if buf.is_empty() {
        return None;
    }
    let ctx = DecodeCtx::new(limits, tolerance);
    match ber::frame_len(buf, &ctx) {
        Ok(Some(n)) => {
            let n = n.min(buf.len());
            if n == 0 {
                return None;
            }
            let mut frame = buf.get(..n).unwrap_or_default().to_vec();
            let mut used = n;
            let incoming = match msg::decode_message(&frame, limits, tolerance) {
                Ok(d) => Incoming::Msg {
                    decoded: Box::new(d),
                    raw: frame,
                },
                Err(failure) => {
                    // What is not even a sequence declares any length: the garbage runs
                    // to the next request, whatever it declared.
                    if frame.first() != Some(&0x30) {
                        used = record::garbage_end(buf);
                        frame = buf.get(..used).unwrap_or_default().to_vec();
                    }
                    Incoming::Bad {
                        failure,
                        raw: frame,
                    }
                }
            };
            Some((incoming, used))
        }
        Ok(None) => None,
        Err(error) => {
            let used = record::garbage_end(buf);
            let raw = buf.get(..used.min(cap)).unwrap_or_default().to_vec();
            Some((Incoming::Unframeable { error, raw }, used))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::declared_length;

    #[test]
    fn a_length_is_read_from_a_sequence_header_only_once_it_is_whole() {
        assert_eq!(declared_length(b""), None);
        assert_eq!(declared_length(b"G"), Some(0));
        assert_eq!(declared_length(&[0x30]), None);
        assert_eq!(declared_length(&[0x30, 0x03]), Some(5));
        assert_eq!(declared_length(&[0x30, 0x82, 0x01]), None);
        assert_eq!(declared_length(&[0x30, 0x82, 0x01, 0x00]), Some(260));
        assert_eq!(declared_length(&[0x30, 0x80]), Some(0));
        assert_eq!(declared_length(&[0x30, 0x85, 1, 1, 1, 1, 1]), Some(0));
    }
}
