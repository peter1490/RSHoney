//! The stream engine: framing, dispatch, reactions, responses.

mod bind;
mod ops;
mod persist;
mod search;

use std::collections::{HashSet, VecDeque};
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use rsh_base::{BoxedIo, ConnInfo, Env, Io, TokenExchange, random_array};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::ber::{self, BerError, Class, DecodeCtx, Tag};
use crate::eval::{EntryView, Evaluator, Tri};
use crate::events::{AnomalyKind, EndReason, IdentityClass, LdapEvent, LdapHandler, LdapSummary};
use crate::filter::Filter;
use crate::msg::{
    self, Control, DecodeFailure, Decoded, LdapMessage, LdapResult, ProtocolOp, encode_message,
};
use crate::octets::Octets;
use crate::persona::{
    ClassPolicy, ControlKind, Delay, LdapPersona, MatchedDn, MethodMatch, Outcome, PersonaError,
    Reaction, TokenField, TransportMatch, expand_template,
};
use crate::store::{Entry, EntryId};

/// Why [`serve_connection`] could not start.
#[derive(Debug, thiserror::Error)]
pub enum LdapError {
    #[error(transparent)]
    Persona(#[from] PersonaError),
}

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
    let compiled = Compiled::new(&persona, handler.as_ref())?;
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
        identity: Identity::Anonymous,
        sasl: None,
        layer_possible: false,
        tls,
        pages: Vec::new(),
        cookie_counter: 0,
        bound_ndn: None,
        persist: Vec::new(),
        template_counter: 0,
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
}

fn parse_filter(field: &str, f: &str) -> Result<Filter, PersonaError> {
    Filter::parse_str(f).map_err(|e| PersonaError {
        field: field.to_owned(),
        reason: e.to_string(),
    })
}

impl Compiled {
    fn new(p: &LdapPersona, h: &dyn LdapHandler) -> Result<Self, PersonaError> {
        let schema = h.directory().schema();
        let keys = |list: &[String]| -> HashSet<String> {
            list.iter().map(|a| schema.canonical(a)).collect()
        };
        let mut state_rules = Vec::new();
        for r in &p.bind.state_rules {
            state_rules.push((
                parse_filter("bind.state_rules", &r.filter)?,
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
    pub identity: Identity,
    pub sasl: Option<SaslState>,
    pub layer_possible: bool,
    pub tls: bool,
    pub pages: Vec<PageState>,
    pub cookie_counter: u64,
    /// Normalised DN of the bound identity (its entry, or the bind name).
    pub bound_ndn: Option<String>,
    /// Open persistent and synchronising searches.
    pub(crate) persist: Vec<persist::Persistent>,
    /// Counter of persona BER templates on this connection.
    pub template_counter: u64,
    pub summary: LdapSummary,
    started: tokio::time::Instant,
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
        self.hidden_attr(key)
            || (self.self_only_keys().contains(key) && self.bound_ndn.as_deref() != Some(ndn))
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
        let principal = self.identity.principal().unwrap_or_default().to_owned();
        let code = spec.code.to_string();
        let vars = |n: &str| -> Option<String> {
            Some(match n {
                "dn" => t.dn.clone(),
                "user" => t.user.clone(),
                "oid" => t.oid.clone(),
                "attribute" => t.attribute.clone(),
                "mechanism" => t.mechanism.clone(),
                "op" => t.op.clone(),
                "code" => code.clone(),
                "principal" => principal.clone(),
                _ => return None,
            })
        };
        LdapResult {
            code: spec.code,
            matched_dn: Octets::from(match spec.matched_dn {
                MatchedDn::Empty => String::new(),
                MatchedDn::Closest => t.matched.clone(),
                MatchedDn::Request => t.dn.clone(),
            }),
            message: Octets::from(expand_template(&spec.message, &vars)),
            referral: spec.referral.as_ref().map(|urls| {
                urls.iter()
                    .map(|u| Octets::from(expand_template(u, &vars)))
                    .collect()
            }),
        }
    }

    async fn send(&mut self, bytes: &[u8]) -> Result<(), EndReason> {
        let idle = Duration::from_secs(self.p.connection.idle_timeout_secs);
        let io = self.io.as_mut().ok_or(EndReason::Io {
            error: "stream gone".into(),
        })?;
        let fut = async move {
            io.write_all(bytes).await?;
            io.flush().await
        };
        match tokio::time::timeout(idle, fut).await {
            Err(_) => Err(EndReason::IdleTimeout),
            Ok(Err(e)) => Err(EndReason::Io {
                error: e.to_string(),
            }),
            Ok(Ok(())) => {
                self.summary.bytes_out = self.summary.bytes_out.saturating_add(bytes.len() as u64);
                self.summary.largest_write = self.summary.largest_write.max(bytes.len());
                Ok(())
            }
        }
    }

    pub async fn send_msg(
        &mut self,
        id: i64,
        op: ProtocolOp,
        controls: Option<Vec<Control>>,
    ) -> Result<(), EndReason> {
        let m = LdapMessage {
            message_id: id,
            op,
            controls,
            trailing: Vec::new(),
        };
        let bytes = encode_message(&m, &self.p.encoding.lengths);
        self.send(&bytes).await
    }

    pub async fn send_notice(&mut self, o: Outcome) -> Result<(), EndReason> {
        let result = self.result(o, &Tpl::default());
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
            Reaction::Close => Err(end),
            Reaction::Notice { outcome } => {
                self.send_notice(outcome).await?;
                Err(end)
            }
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
                    None => self.send_notice(outcome).await?,
                }
                if then_close { Err(end) } else { Ok(()) }
            }
        }
    }

    /// Pads processing time up to a delay drawn from `d`.
    pub async fn pace(&mut self, d: Delay, t0: Duration) {
        if d.max_ms == 0 {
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

    /// Evaluates `f` on an entry without access restrictions (persona rules).
    pub fn eval_plain(&self, f: &Filter, entry: &Entry, id: Option<EntryId>) -> bool {
        let h = Arc::clone(&self.h);
        let none = |_: &str| false;
        let ev = Evaluator::new(
            h.directory(),
            &self.p.matching,
            &none,
            self.env.now(),
            self.p.limits.max_filter_steps,
        );
        matches!(ev.eval(f, EntryView { entry, id }), Ok(Tri::True))
    }

    /// Checks controls: unknown ones are reported; an unrecognised critical control, or a
    /// critical control that does not apply to this operation, gives the outcome to answer.
    pub fn check_controls(
        &mut self,
        id: i64,
        controls: &[Control],
        applies: &dyn Fn(&ControlKind) -> bool,
        tpl: &mut Tpl,
    ) -> Option<Outcome> {
        for c in controls {
            let oid = lossy(&c.oid);
            match self
                .p
                .controls
                .iter()
                .find(|s| s.oid == oid)
                .map(|s| s.kind.clone())
            {
                None => {
                    self.anomaly(
                        AnomalyKind::UnknownControl,
                        Some(id),
                        oid.clone(),
                        Vec::new(),
                        &[],
                    );
                    if c.critical() {
                        tpl.oid = oid;
                        return Some(Outcome::UnavailableCriticalExtension);
                    }
                }
                Some(k) => {
                    if !applies(&k) && !matches!(k, ControlKind::Ignore) && c.critical() {
                        tpl.oid = oid;
                        return Some(Outcome::UnavailableCriticalExtension);
                    }
                }
            }
        }
        None
    }

    /// The first security rule matching this bind, if any.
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

    fn try_frame(&mut self) -> Option<Incoming> {
        if self.inbuf.is_empty() {
            return None;
        }
        let cap = self.p.limits.max_event_bytes;
        if self.layer_possible && self.inbuf.first() != Some(&0x30) {
            let raw = self
                .inbuf
                .get(..self.inbuf.len().min(cap))
                .unwrap_or_default()
                .to_vec();
            self.inbuf.clear();
            return Some(Incoming::Wrapped { raw });
        }
        let limits = self.decode_limits();
        let ctx = DecodeCtx::new(limits, self.p.tolerance);
        match ber::frame_len(&self.inbuf, &ctx) {
            Ok(Some(n)) => {
                let frame: Vec<u8> = self.inbuf.drain(..n.min(self.inbuf.len())).collect();
                Some(
                    match msg::decode_message(&frame, limits, self.p.tolerance) {
                        Ok(d) => Incoming::Msg {
                            decoded: Box::new(d),
                            raw: frame,
                        },
                        Err(failure) => Incoming::Bad {
                            failure,
                            raw: frame,
                        },
                    },
                )
            }
            Ok(None) => None,
            Err(error) => {
                let raw = self
                    .inbuf
                    .get(..self.inbuf.len().min(cap))
                    .unwrap_or_default()
                    .to_vec();
                self.inbuf.clear();
                Some(Incoming::Unframeable { error, raw })
            }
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
        let lifetime = Duration::from_secs(self.p.connection.max_connection_secs);
        let remaining = lifetime
            .checked_sub(self.started.elapsed())
            .ok_or(EndReason::LifetimeExceeded)?;
        let idle = Duration::from_secs(self.p.connection.idle_timeout_secs);
        let wait = idle.min(remaining);
        let h = Arc::clone(&self.h);
        let watched = match (h.overlay(), self.identity.principal()) {
            (Some(o), Some(p)) if !self.persist.is_empty() => Some((o, p.to_owned())),
            _ => None,
        };
        let wake = {
            let io = self.io.as_mut().ok_or(EndReason::Io {
                error: "stream gone".into(),
            })?;
            self.inbuf.reserve(16 * 1024);
            let read = tokio::time::timeout(wait, io.read_buf(&mut self.inbuf));
            match &watched {
                Some((overlay, principal)) => {
                    let changed = overlay.changed();
                    tokio::pin!(changed);
                    changed.as_mut().enable();
                    let seen = self.persist.iter().map(|p| p.seen).min().unwrap_or(0);
                    if overlay.seq(principal) > seen {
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

    async fn next_incoming(&mut self) -> Result<Option<Incoming>, EndReason> {
        loop {
            if let Some(i) = self.queue.pop_front() {
                return Ok(Some(i));
            }
            if let Some(i) = self.try_frame() {
                return Ok(Some(i));
            }
            if self.eof {
                if !self.inbuf.is_empty() {
                    let raw = std::mem::take(&mut self.inbuf);
                    self.anomaly(
                        AnomalyKind::Unframeable,
                        None,
                        "connection closed inside a message",
                        Vec::new(),
                        &raw,
                    );
                }
                return Ok(None);
            }
            self.read_more().await?;
        }
    }

    /// Reads what is available without waiting, frames it into the queue, and reports
    /// whether the client abandoned `target` or asked to stop (unbind, close).
    pub async fn poll_interrupt(&mut self, target: i64) -> Interrupt {
        let max = self.p.connection.max_read_ahead as usize;
        if !self.eof
            && self.queue.len() < max
            && self.inbuf.len() < self.decode_limits().max_message_bytes
        {
            if let Some(io) = self.io.as_mut() {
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
                match res {
                    Some(Ok(0)) | Some(Err(_)) => self.eof = true,
                    Some(Ok(n)) => {
                        self.summary.bytes_in = self.summary.bytes_in.saturating_add(n as u64);
                        self.inbuf
                            .extend_from_slice(tmp.get(..n).unwrap_or_default());
                    }
                    None => {}
                }
            }
            while self.queue.len() < max {
                match self.try_frame() {
                    Some(i) => self.queue.push_back(i),
                    None => break,
                }
            }
        }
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
        loop {
            let inc = match self.next_incoming().await {
                Ok(Some(i)) => i,
                Ok(None) => return EndReason::ClientClosed,
                Err(e) => return e,
            };
            if let Err(e) = self.handle(inc).await {
                return e;
            }
            if !self.persist.is_empty()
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
                if self.summary.messages > self.p.connection.max_operations {
                    let r = self.p.connection.over_operations;
                    return self
                        .react(r, Some(id), tag, &Tpl::default(), EndReason::MaxOperations)
                        .await;
                }
                if !decoded.deviations.is_empty() {
                    self.anomaly(
                        AnomalyKind::BerDeviation,
                        Some(id),
                        "tolerated BER deviation",
                        decoded.deviations.clone(),
                        &raw,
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
                self.dispatch(*decoded, raw).await
            }
            Incoming::Bad { failure, raw } => {
                let by_part = failure.part.and_then(|pt| {
                    self.p
                        .malformed
                        .bad_parts
                        .iter()
                        .find(|r| r.part == pt)
                        .map(|r| r.reaction)
                });
                let (kind, reaction) = match (&failure.error, failure.message_id) {
                    (
                        BerError::Limit { .. } | BerError::TooManyElements | BerError::TooDeep,
                        Some(_),
                    ) => (AnomalyKind::LimitExceeded, self.p.malformed.limit_exceeded),
                    (_, None) => (AnomalyKind::BadEnvelope, self.p.malformed.undecodable),
                    (_, Some(_)) => (
                        AnomalyKind::BadOperation,
                        by_part.unwrap_or(self.p.malformed.bad_operation),
                    ),
                };
                self.anomaly(
                    kind,
                    failure.message_id,
                    failure.error.to_string(),
                    failure.deviations.clone(),
                    &raw,
                );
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
                self.anomaly(kind, None, error.to_string(), Vec::new(), &raw);
                self.react(reaction, None, None, &Tpl::default(), EndReason::Malformed)
                    .await?;
                // Framing is lost: the stream cannot continue.
                Err(EndReason::Malformed)
            }
            Incoming::Wrapped { raw } => {
                self.anomaly(
                    AnomalyKind::SaslWrappedTraffic,
                    None,
                    "SASL security layer traffic",
                    Vec::new(),
                    &raw,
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
            ..
        } = d;
        let id = message.message_id;
        let tag = op_tag(&message.op);
        let controls = message.controls.unwrap_or_default();
        match message.op {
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
                self.anomaly(
                    AnomalyKind::UnknownOperation,
                    Some(id),
                    t.to_string(),
                    Vec::new(),
                    &raw,
                );
                let r = self.p.malformed.unknown_operation;
                self.react(r, Some(id), Some(t), &Tpl::default(), EndReason::Malformed)
                    .await
            }
            other => {
                self.anomaly(
                    AnomalyKind::ResponseFromClient,
                    Some(id),
                    other.name(),
                    Vec::new(),
                    &raw,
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
