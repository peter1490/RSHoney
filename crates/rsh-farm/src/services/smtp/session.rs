//! One SMTP session: the engine's handler (credentials, STARTTLS, recipients, the mail sink)
//! and the translation of its events into rsh-core events.
//!
//! | Engine event | rsh-core event |
//! |---|---|
//! | `command` (with the MAIL/RCPT verdicts and STARTTLS outcome it produced) | `rshoney.line` |
//! | `message` | `rshoney.line` with ECS `email`, plus `rshoney.file` for the stored message |
//! | `credential`, `auth_aborted` with a user name | `rshoney.credential` |
//! | `anomaly`, `error_limit_reached` | `rshoney.anomaly` |
//! | greeting, command order, capabilities used (at the end) | `rshoney.line` with `state: client_profile` |
//!
//! The TLS event of STARTTLS is emitted by [`StartTls`]; the session summary by the pipeline.

use std::sync::Arc;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::{AuthPolicy, BoxFuture, ConnInfo, TlsUpgrader, TokenExchangeFactory};
use rsh_core::event::{Capture, Email, EmailAddresses, LineDetail};
use rsh_proto_mailbox::{MailDate, MailStore};
use rsh_proto_smtp::{
    Envelope, MailSink, MessageOutcome, MessageWriter, PersonaRecipientPolicy, RecipientPolicy,
    SinkError, SmtpEvent, SmtpEventKind, SmtpHandler, Transfer,
};
use serde_json::{Map, Value, json};

use super::SmtpInstance;
use super::descriptor::DeliveryDescriptor;
use crate::services::SessionCtx;
use crate::shared::mail::{
    CapturedMessage, EventPump, MessageCapture, ObjectSlot, StartTls, aborted_credential,
    anomaly_event, count_request, credential_event, file_event, jsonify, label, line_event,
    lossy_capped, parse_head, split_command,
};
use crate::shared::redact::{Held, is_auth_verb};

/// Engine service name (persona accounts list it).
const SERVICE: &str = rsh_proto_smtp::SERVICE;
/// Verbs kept in the client profile.
const PROFILE_VERBS: usize = 48;
/// Distinct entries kept in each other profile list.
const PROFILE_LIST: usize = 16;

/// Local delivery of one decoy version.
pub(crate) struct Delivery {
    pub(crate) store: Arc<rsh_proto_mailbox::MemoryStore>,
    /// Principals that can read the store (seeded accounts, IMAP/POP3 account principals).
    pub(crate) readers: Vec<String>,
    pub(crate) cfg: DeliveryDescriptor,
}

/// The reader a local recipient resolves to: the principal of its explicit address mapping
/// or its local part, matched against the readers exactly, then without regard to case (also
/// against the user part of `DOMAIN\user` principals). Recipients no one can read are not
/// delivered.
fn reader_for(cfg: &DeliveryDescriptor, readers: &[String], rcpt: &str) -> Option<String> {
    let wanted = cfg.principal_for(rcpt)?;
    if readers.contains(&wanted) {
        return Some(wanted);
    }
    readers
        .iter()
        .find(|r| {
            r.eq_ignore_ascii_case(&wanted)
                || r.rsplit_once('\\')
                    .is_some_and(|(_, user)| user.eq_ignore_ascii_case(&wanted))
        })
        .cloned()
}

impl std::fmt::Debug for Delivery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Delivery")
            .field("folder", &self.cfg.folder)
            .finish_non_exhaustive()
    }
}

impl Delivery {
    /// Appends `message` to the mailbox of each local recipient; returns the principals.
    async fn deliver(
        &self,
        envelope: &Envelope,
        conn: &ConnInfo,
        queue_id: Option<&str>,
        message: &[u8],
        now: std::time::SystemTime,
    ) -> Vec<String> {
        let mut done: Vec<String> = Vec::new();
        let date = MailDate::from_system(now, self.cfg.utc_offset_minutes);
        let client_ip = conn.peer.ip().to_string();
        for rcpt in &envelope.rcpt_to {
            let Some(principal) = reader_for(&self.cfg, &self.readers, rcpt) else {
                continue;
            };
            if done.contains(&principal) {
                continue;
            }
            let mut bytes = self.cfg.header_block(&[
                ("sender", envelope.mail_from.as_str()),
                ("recipient", rcpt.as_str()),
                ("client_name", envelope.client_name.as_deref().unwrap_or("")),
                ("client_ip", client_ip.as_str()),
                ("queue_id", queue_id.unwrap_or("")),
            ]);
            bytes.extend_from_slice(message);
            let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            if self.store.append_budget(&principal).await < size {
                tracing::debug!(%principal, "mailbox append budget exhausted: not delivered");
                continue;
            }
            match self
                .store
                .append(
                    &principal,
                    &self.cfg.folder,
                    &self.cfg.flags,
                    date,
                    Bytes::from(bytes),
                )
                .await
            {
                Ok(_) => done.push(principal),
                Err(e) => tracing::debug!(error = %e, %principal, "local delivery failed"),
            }
        }
        done
    }
}

/// Fingerprint material gathered over the session.
#[derive(Debug, Default)]
struct Profile {
    greeting: Option<(String, String)>,
    verbs: Vec<String>,
    capabilities: Vec<String>,
    mechanisms: Vec<String>,
    anomalies: Vec<String>,
    lowercase_verbs: bool,
    commands: u64,
}

fn push_distinct(list: &mut Vec<String>, item: String) {
    if list.len() < PROFILE_LIST && !list.contains(&item) {
        list.push(item);
    }
}

impl Profile {
    fn is_empty(&self) -> bool {
        self.greeting.is_none() && self.verbs.is_empty() && self.anomalies.is_empty()
    }

    fn to_json(&self) -> Value {
        json!({
            "greeting_verb": self.greeting.as_ref().map(|g| g.0.clone()),
            "client_name": self.greeting.as_ref().map(|g| g.1.clone()),
            "verbs": self.verbs,
            "capabilities_used": self.capabilities,
            "auth_mechanisms": self.mechanisms,
            "anomalies": self.anomalies,
            "lowercase_verbs": self.lowercase_verbs,
            "commands": self.commands,
        })
    }
}

#[derive(Debug, Default)]
struct State {
    sequence: u64,
    /// Effects of the command being handled (MAIL and RCPT verdicts, STARTTLS outcome),
    /// attached to its `rshoney.line` event.
    pending: Map<String, Value>,
    profile: Profile,
    /// Anomalies of the command being read.
    held: Held,
}

/// The mail sink of one session: messages stream into the recording; accepted ones for
/// local recipients are delivered to the decoy's mail store.
pub(crate) struct SessionSink {
    ctx: SessionCtx,
    slot: Arc<ObjectSlot>,
    delivery: Option<Arc<Delivery>>,
}

struct SessionMessage {
    capture: MessageCapture,
    full: Option<Vec<u8>>,
    max_full: usize,
    envelope: Envelope,
    conn: ConnInfo,
    slot: Arc<ObjectSlot>,
    delivery: Option<Arc<Delivery>>,
    env: Arc<dyn rsh_base::Env>,
}

impl MailSink for SessionSink {
    fn open<'a>(
        &'a self,
        conn: &'a ConnInfo,
        envelope: &'a Envelope,
    ) -> BoxFuture<'a, Result<Box<dyn MessageWriter>, SinkError>> {
        Box::pin(async move {
            let capture = MessageCapture::open(&self.ctx, "smtp-message").await;
            let local = self.delivery.as_ref().filter(|d| {
                envelope
                    .rcpt_to
                    .iter()
                    .any(|r| d.cfg.principal_for(r).is_some())
            });
            Ok(Box::new(SessionMessage {
                capture,
                full: local.map(|_| Vec::new()),
                max_full: local.map_or(0, |d| d.cfg.max_message_bytes),
                envelope: envelope.clone(),
                conn: conn.clone(),
                slot: self.slot.clone(),
                delivery: local.cloned(),
                env: self.ctx.env.clone(),
            }) as Box<dyn MessageWriter>)
        })
    }
}

impl MessageWriter for SessionMessage {
    fn write<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            if let Some(full) = self.full.as_mut() {
                if full.len().saturating_add(chunk.len()) <= self.max_full {
                    full.extend_from_slice(chunk);
                } else {
                    // Too large to deliver: only the recording keeps it.
                    self.full = None;
                }
            }
            self.capture.write(chunk).await;
            Ok(())
        })
    }

    fn finish(
        self: Box<Self>,
        outcome: MessageOutcome,
    ) -> BoxFuture<'static, Result<(), SinkError>> {
        let me = *self;
        Box::pin(async move {
            let (object, head) = me.capture.finish().await;
            let mut delivered = Vec::new();
            if let (Some(delivery), Some(full)) = (&me.delivery, &me.full)
                && outcome.will_accept
                && outcome.complete
                && !outcome.truncated
            {
                delivered = delivery
                    .deliver(
                        &me.envelope,
                        &me.conn,
                        outcome.queue_id.as_deref(),
                        full,
                        me.env.now(),
                    )
                    .await;
            }
            me.slot.put(CapturedMessage {
                key: outcome.sha256,
                object,
                head,
                delivered,
            });
            Ok(())
        })
    }
}

/// The engine's handler for one session.
pub(crate) struct SmtpSession {
    inst: Arc<SmtpInstance>,
    ctx: SessionCtx,
    pump: Arc<EventPump>,
    upgrader: Option<StartTls>,
    sink: SessionSink,
    recipients: PersonaRecipientPolicy,
    state: Mutex<State>,
}

impl SmtpSession {
    /// The handler of one session.
    pub(crate) fn new(
        inst: Arc<SmtpInstance>,
        ctx: SessionCtx,
        pump: Arc<EventPump>,
        upgrader: Option<StartTls>,
    ) -> Self {
        let sink = SessionSink {
            ctx: ctx.clone(),
            slot: Arc::new(ObjectSlot::default()),
            delivery: inst.delivery.clone(),
        };
        Self {
            inst,
            ctx,
            pump,
            upgrader,
            sink,
            recipients: PersonaRecipientPolicy,
            state: Mutex::new(State::default()),
        }
    }

    /// Emits the client profile (fingerprint material) gathered over the session.
    pub(crate) fn finish(&self) {
        self.release(false);
        let st = self.state.lock();
        if st.profile.is_empty() {
            return;
        }
        let mut line = LineDetail {
            protocol: Some(SERVICE.into()),
            state: Some("client_profile".into()),
            ..LineDetail::default()
        };
        line.extra
            .insert("client_profile".into(), st.profile.to_json());
        drop(st);
        self.pump.push(line_event(&self.ctx, line, None));
    }

    /// Publishes the held anomalies; `secret`: their command carried a password.
    fn release(&self, secret: bool) {
        let reported = self.ctx.emitter.reported();
        let held = self.state.lock().held.release(secret, reported);
        held.into_iter().for_each(|e| self.pump.push(e));
    }

    fn command(
        &self,
        verb: &str,
        raw: &[u8],
        redacted: bool,
        line_ending: &rsh_proto_smtp::LineEndingSeen,
        replies: &[u16],
    ) {
        count_request(&self.ctx);
        self.release(redacted || is_auth_verb(verb));
        let (sent, argument) = split_command(raw, 0, 1);
        let mut st = self.state.lock();
        let seq = st.sequence;
        st.sequence = st.sequence.saturating_add(1);
        let p = &mut st.profile;
        p.commands = p.commands.saturating_add(1);
        if let Some(s) = &sent
            && s.chars().any(|c| c.is_ascii_lowercase())
        {
            p.lowercase_verbs = true;
        }
        if p.verbs.len() < PROFILE_VERBS {
            p.verbs.push(if verb.is_empty() {
                String::new()
            } else {
                crate::shared::text::cap(verb, 32)
            });
        }
        let mut line = LineDetail {
            protocol: Some(SERVICE.into()),
            verb: sent.or_else(|| (!verb.is_empty()).then(|| verb.to_owned())),
            argument,
            raw: Some(lossy_capped(raw)),
            reply_code: replies.last().copied(),
            sequence: Some(seq),
            ..LineDetail::default()
        };
        let extra = &mut line.extra;
        extra.insert("command".into(), Value::String(verb.to_owned()));
        extra.insert("replies".into(), json!(replies));
        extra.insert("line_ending".into(), Value::String(label(line_ending)));
        if redacted {
            extra.insert("redacted".into(), Value::Bool(true));
        }
        for (k, v) in std::mem::take(&mut st.pending) {
            extra.insert(k, v);
        }
        drop(st);
        self.pump.push(line_event(&self.ctx, line, None));
    }

    #[allow(clippy::too_many_arguments)]
    fn message(
        &self,
        envelope: &Envelope,
        size: u64,
        stored: u64,
        sha256: &str,
        truncated: bool,
        complete: bool,
        accepted: bool,
        queue_id: Option<&String>,
    ) {
        let captured = self.sink.slot.take(sha256).unwrap_or_default();
        let head = parse_head(&captured.head);
        let mut from = Vec::new();
        if !envelope.mail_from.is_empty() {
            from.push(lossy_capped(envelope.mail_from.as_bytes()));
        }
        for a in head.from {
            if !from.contains(&a) {
                from.push(a);
            }
        }
        let email = Email {
            from: (!from.is_empty()).then(|| EmailAddresses {
                address: Some(from),
                ..EmailAddresses::default()
            }),
            to: (!envelope.rcpt_to.is_empty()).then(|| EmailAddresses {
                address: Some(
                    envelope
                        .rcpt_to
                        .iter()
                        .map(|a| lossy_capped(a.as_bytes()))
                        .collect(),
                ),
                ..EmailAddresses::default()
            }),
            subject: head.subject,
            message_id: head.message_id,
            x_mailer: head.x_mailer,
            content_type: head.content_type,
            ..Email::default()
        };
        let seq = {
            let mut st = self.state.lock();
            let s = st.sequence;
            st.sequence = st.sequence.saturating_add(1);
            s
        };
        let mut line = LineDetail {
            protocol: Some(SERVICE.into()),
            verb: Some(match envelope.transfer {
                Transfer::Data => "DATA".into(),
                Transfer::Bdat => "BDAT".into(),
            }),
            state: Some("message".into()),
            sequence: Some(seq),
            ..LineDetail::default()
        };
        let extra = &mut line.extra;
        extra.insert(
            "message".into(),
            json!({
                "size": size,
                "stored": stored,
                "sha256": sha256,
                "truncated": truncated,
                "complete": complete,
                "accepted": accepted,
                "queue_id": queue_id,
                "envelope": jsonify(envelope),
                "delivered_to": captured.delivered,
                "object": captured.object.as_ref().map(|o| json!({
                    "sha256": o.sha256, "size": o.size, "truncated": o.truncated,
                })),
            }),
        );
        let mut event = line_event(&self.ctx, line, Some(email));
        if let Some(o) = &captured.object {
            event
                .rshoney
                .capture
                .get_or_insert_with(Capture::default)
                .request_body_sha256 = Some(o.sha256.clone());
        }
        self.pump.push(event);
        if let Some(o) = &captured.object {
            self.pump.push(file_event(&self.ctx, SERVICE, o, None));
        }
    }

    fn on(&self, kind: &SmtpEventKind) {
        let ctx = &self.ctx;
        match kind {
            SmtpEventKind::Command {
                verb,
                raw,
                redacted,
                line_ending,
                replies,
            } => self.command(verb, raw, *redacted, line_ending, replies),
            SmtpEventKind::ClientGreeting { verb, name, .. } => {
                self.state.lock().profile.greeting =
                    Some((verb.clone(), crate::shared::text::cap(name, 255)));
            }
            SmtpEventKind::CapabilityUsed { capability, detail } => {
                let item = match detail {
                    Some(d) => format!("{capability} {}", crate::shared::text::cap(d, 64)),
                    None => capability.clone(),
                };
                push_distinct(&mut self.state.lock().profile.capabilities, item);
            }
            SmtpEventKind::Credential {
                credential,
                authzid,
                decision,
            } => {
                push_distinct(
                    &mut self.state.lock().profile.mechanisms,
                    credential.mechanism.clone(),
                );
                self.pump.push(credential_event(
                    ctx,
                    &self.inst.auth,
                    SERVICE,
                    credential,
                    Some(decision),
                    authzid.as_deref(),
                ));
            }
            SmtpEventKind::AuthAborted {
                mechanism,
                username,
            } => {
                push_distinct(
                    &mut self.state.lock().profile.mechanisms,
                    mechanism.to_ascii_lowercase(),
                );
                if let Some(u) = username {
                    self.pump.push(credential_event(
                        ctx,
                        &self.inst.auth,
                        SERVICE,
                        &aborted_credential(mechanism, u),
                        None,
                        None,
                    ));
                }
            }
            SmtpEventKind::MailFrom {
                address,
                params,
                accepted,
            } => {
                self.state.lock().pending.insert(
                    "mail_from".into(),
                    json!({
                        "address": lossy_capped(address.as_bytes()),
                        "params": jsonify(params),
                        "accepted": accepted,
                    }),
                );
            }
            SmtpEventKind::RcptTo {
                address,
                decision,
                accepted,
            } => {
                self.state.lock().pending.insert(
                    "rcpt_to".into(),
                    json!({
                        "address": lossy_capped(address.as_bytes()),
                        "decision": decision.as_ref().map(label),
                        "accepted": accepted,
                    }),
                );
            }
            SmtpEventKind::Message {
                envelope,
                size,
                stored,
                sha256,
                truncated,
                complete,
                accepted,
                queue_id,
            } => self.message(
                envelope,
                *size,
                *stored,
                sha256,
                *truncated,
                *complete,
                *accepted,
                queue_id.as_ref(),
            ),
            SmtpEventKind::StartTls(outcome) => {
                self.state
                    .lock()
                    .pending
                    .insert("starttls".into(), jsonify(outcome));
            }
            SmtpEventKind::Anomaly { kind, detail, raw } => {
                let code = label(kind);
                let event = anomaly_event(ctx, SERVICE, &code, detail, raw.as_deref());
                let now = {
                    let mut st = self.state.lock();
                    push_distinct(&mut st.profile.anomalies, code);
                    st.held
                        .hold(event, raw.as_deref(), self.ctx.emitter.reported())
                };
                if let Some(e) = now {
                    self.pump.push(e);
                }
            }
            SmtpEventKind::ErrorLimitReached { errors } => {
                self.pump.push(anomaly_event(
                    ctx,
                    SERVICE,
                    "error_limit_reached",
                    &format!("{errors} errors counted"),
                    None,
                ));
            }
            SmtpEventKind::SessionStart { .. } | SmtpEventKind::SessionEnd(_) => {}
        }
    }
}

impl SmtpHandler for SmtpSession {
    fn on_event(&self, _conn: &ConnInfo, event: &SmtpEvent) {
        self.on(&event.kind);
    }

    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader> {
        self.upgrader.as_ref().map(|u| u as &dyn TlsUpgrader)
    }

    fn auth_policy(&self) -> &dyn AuthPolicy {
        self.inst.auth.as_ref()
    }

    fn token_exchange(&self) -> Option<&dyn TokenExchangeFactory> {
        self.inst.ntlm.as_deref()
    }

    fn recipient_policy(&self) -> &dyn RecipientPolicy {
        &self.recipients
    }

    fn mail_sink(&self) -> &dyn MailSink {
        &self.sink
    }

    fn shutdown_signal(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.ctx.cancel.cancelled())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(extra: &str) -> DeliveryDescriptor {
        let text = format!(
            "store: s\nstore_limits:\n  max_principals: 1\n  append_bytes_per_principal: 1\n  \
             folders_per_principal: 1\n  messages_per_folder: 1\n  keywords_per_folder: 1\n  \
             flags_per_message: 1\n  folder_name_max: 1\nfolder: INBOX\n\
             max_message_bytes: 1024\ndomains: [example.test]\n{extra}"
        );
        serde_yaml_ng::from_str(&text).unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn recipients_resolve_to_readers_only() {
        let readers = vec![
            "alice".to_string(),
            "CORP\\Bob".to_string(),
            "Carol".to_string(),
        ];
        let c = cfg("addresses:\n  sales@example.test: alice\n  ghost@example.test: nobody\n");
        let r = |a: &str| reader_for(&c, &readers, a);
        assert_eq!(r("alice@example.test").as_deref(), Some("alice"));
        assert_eq!(r("ALICE@EXAMPLE.TEST").as_deref(), Some("alice"));
        assert_eq!(r("bob@example.test").as_deref(), Some("CORP\\Bob"));
        assert_eq!(r("carol@example.test").as_deref(), Some("Carol"));
        assert_eq!(r("sales@example.test").as_deref(), Some("alice"));
        assert_eq!(r("ghost@example.test"), None);
        assert_eq!(r("mallory@example.test"), None);
        assert_eq!(r("alice@elsewhere.example"), None);
        assert_eq!(r("not-an-address"), None);
    }
}
