//! Helpers of the mail services (SMTP, IMAP and POP3): the TLS a surface serves (implicit
//! or in band), the engine persona's host name check, the NTLM factory and credential events
//! with the SASL authorisation identity, message capture into the recording, message header
//! parsing, and the command-line events. The generic pieces (TLS with capture, the event
//! pump, stored objects, text caps) are re-exported from the shared modules.
//!
//! Nothing here is visible to the client: every byte a client sees comes from an engine
//! persona or a TLS persona named by a descriptor (rule R1).

use std::collections::VecDeque;
use std::sync::Arc;

use parking_lot::Mutex;
use rsh_base::{AuthDecision, CapturedCredential, TokenExchangeFactory};
use rsh_core::event::{
    AnomalyDetail, ArtifactDetail, ArtifactOrigin, Event, File, FileArtifact, Hashes, LineCommand,
    LineDetail, Payload,
};
use rsh_recorder::{ArtifactEntry, BodyMeta, BodyRole, BodyWriter, RecorderError, SessionHandle};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::services::{DecoyContext, SessionCtx};
use crate::shared::access;
use crate::shared::auth::HoneyAuth;

pub use crate::shared::credentials::{aborted_credential, any_account_for};
pub use crate::shared::descriptor::{load_descriptor, text_and_digest as descriptor_text};
pub use crate::shared::pump::{BridgeLimits, EventPump, PumpTask, StoredObject, count_request};
pub use crate::shared::text::{capped as capped_str, lossy_capped};
pub use crate::shared::tls::{ServiceTls as MailTls, StartTls, TlsRef, implicit_handshake};

/// Name of the mail services' event queue in `events_dropped` events.
pub const EVENT_QUEUE: &str = "mail-bridge";

/// Longest text (in characters) copied from client input into an event field.
pub const MAX_EVENT_TEXT: usize = 2048;
/// Bytes of a message kept in memory to read its header fields for the event.
pub const MAX_HEAD_BYTES: usize = 16 * 1024;
/// Longest header value (in characters) written to an event.
const MAX_HEADER_VALUE: usize = 1024;
/// Stored objects remembered until the engine reports the message they belong to.
const MAX_PENDING_OBJECTS: usize = 4;

// ---------------------------------------------------------------------------------------------
// Descriptors
// ---------------------------------------------------------------------------------------------

/// Override of the engine persona and TLS for one surface protocol (`submission`, `imaps`…).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SurfaceOverride {
    /// Engine persona for surfaces of this protocol.
    #[serde(default)]
    pub persona: Option<String>,
    /// TLS for surfaces of this protocol (a surface `tls` block still wins).
    #[serde(default)]
    pub tls: Option<TlsRef>,
}

// ---------------------------------------------------------------------------------------------
// Descriptors and TLS
// ---------------------------------------------------------------------------------------------

/// Parses a descriptor text as YAML (a superset of JSON).
pub fn parse_descriptor<T: DeserializeOwned>(text: &str) -> Result<T, String> {
    serde_yaml_ng::from_str(text).map_err(|e| e.to_string())
}

/// How a surface serves TLS.
#[derive(Debug, Default, Clone)]
pub struct SurfaceTls {
    /// TLS persona and certificate, when the surface offers TLS at all.
    pub tls: Option<Arc<MailTls>>,
    /// TLS from the first byte (`smtps`, `imaps`, `pop3s`); otherwise in band.
    pub implicit: bool,
}

/// Resolves the TLS of the surface: the surface's `tls` block, else the override for its
/// protocol, else the descriptor's. Implicit-TLS protocols must have one.
pub fn resolve_tls(
    ctx: &DecoyContext<'_>,
    implicit_protocols: &[&str],
    over: Option<&TlsRef>,
    descriptor: Option<&TlsRef>,
    warnings: &mut Vec<String>,
) -> Result<SurfaceTls, String> {
    let implicit = implicit_protocols
        .iter()
        .any(|p| ctx.surface.protocol.eq_ignore_ascii_case(p));
    let tls = crate::shared::tls::resolve_tls(ctx, over.or(descriptor), warnings)?;
    if tls.is_none() && implicit {
        return Err(format!(
            "{} surface on port {} has no tls block and the service descriptor names no tls",
            ctx.surface.protocol, ctx.surface.port
        ));
    }
    Ok(SurfaceTls { tls, implicit })
}

/// Warns when the engine persona's host name is not the decoy persona's.
pub fn check_hostname(
    ctx: &DecoyContext<'_>,
    engine: &str,
    hostname: &str,
    warnings: &mut Vec<String>,
) {
    let host = &ctx.persona.persona.host;
    let matches = host.hostname.eq_ignore_ascii_case(hostname)
        || host
            .fqdn
            .as_deref()
            .is_some_and(|f| f.eq_ignore_ascii_case(hostname));
    if !matches {
        warnings.push(format!(
            "{engine} persona host name {hostname} is neither the decoy persona's host name nor its FQDN"
        ));
    }
}

// ---------------------------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------------------------

/// The NTLM/SPNEGO exchange factory named by a descriptor. `offered` lists the persona's
/// token-exchange mechanisms: when it is not empty the descriptor must name a persona. With
/// `tls` (STARTTLS or implicit TLS), NTLMv2 channel bindings are checked against the
/// certificate the connection was served.
pub fn ntlm_factory(
    ctx: &DecoyContext<'_>,
    name: Option<&str>,
    offered: &[String],
    auth: Arc<HoneyAuth>,
    tls: Option<&MailTls>,
    warnings: &mut Vec<String>,
) -> Result<Option<Arc<dyn TokenExchangeFactory>>, String> {
    crate::shared::credentials::ntlm_factory_for(
        ctx,
        name,
        (!offered.is_empty()).then(|| format!("the engine persona offers {}", offered.join(", "))),
        "the engine persona offers no token exchange",
        auth,
        crate::shared::credentials::tls_bindings(tls),
        warnings,
    )
}

/// The credential event of an attempt, with the SASL authorisation identity when one was
/// given.
pub fn credential_event(
    ctx: &SessionCtx,
    honey: &HoneyAuth,
    service: &str,
    credential: &CapturedCredential,
    decision: Option<&AuthDecision>,
    authzid: Option<&str>,
) -> Event {
    let mut extra = Map::new();
    if let Some(z) = authzid {
        extra.insert("authzid".into(), Value::String(capped_str(z)));
    }
    crate::shared::credentials::credential_event(ctx, honey, service, credential, decision, extra)
}

// ---------------------------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------------------------

/// The anomaly event of a protocol anomaly. `code` is the engine's anomaly kind. Its excerpt
/// is `raw` as it is. The SMTP engine gives no bytes of a line that can hold a secret; IMAP
/// holds the event in [`crate::shared::redact::Held`], which cuts the passwords the command
/// reports out of it.
pub fn anomaly_event(
    ctx: &SessionCtx,
    protocol: &str,
    code: &str,
    detail: &str,
    raw: Option<&[u8]>,
) -> Event {
    let mut a = AnomalyDetail {
        protocol: Some(protocol.to_owned()),
        code: Some(code.to_owned()),
        detail: Some(capped_str(detail)),
        ..AnomalyDetail::default()
    };
    if let Some(raw) = raw {
        a.extra
            .insert("excerpt".into(), Value::String(lossy_capped(raw)));
    }
    ctx.emitter.event(Payload::Anomaly(a))
}

/// The snake-case label of a serde unit enum value (engine kinds, reasons).
pub fn label<T: serde::Serialize>(v: &T) -> String {
    crate::shared::text::label(v, &[])
}

/// The close reason of an engine end reason tagged `reason` (`quit`, `client_closed`,
/// `timeout`…). The engine's `shutdown` is `cancelled` when the node cancelled the session.
pub fn close_reason<T: serde::Serialize>(reason: &T, cancelled: bool) -> String {
    let label = match serde_json::to_value(reason) {
        Ok(Value::Object(m)) => m
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned(),
        Ok(Value::String(s)) => s,
        _ => "unknown".to_owned(),
    };
    match label.as_str() {
        "shutdown" if cancelled => "cancelled".to_owned(),
        "io" => "io_error".to_owned(),
        _ => label,
    }
}

/// A JSON rendering of an engine event for `rshoney.line` details: byte arrays named `raw`
/// become lossy text.
pub fn jsonify<T: serde::Serialize>(v: &T) -> Value {
    let mut value = serde_json::to_value(v).unwrap_or(Value::Null);
    if let Value::Object(map) = &mut value {
        textify_raw(map);
    }
    value
}

fn textify_raw(map: &mut Map<String, Value>) {
    if let Some(Value::Array(items)) = map.get("raw") {
        let bytes: Vec<u8> = items
            .iter()
            .filter_map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
            .collect();
        map.insert("raw".into(), Value::String(lossy_capped(&bytes)));
    }
}

/// A `rshoney.line` event for one command (a new transaction).
pub fn line_event(
    ctx: &SessionCtx,
    line: LineDetail,
    email: Option<rsh_core::event::Email>,
) -> Event {
    ctx.emitter
        .transaction_event(Payload::Line(LineCommand { line, email }))
}

/// Splits a command line as sent into its verb and argument (case preserved). `skip` leading
/// tokens are dropped first (the IMAP tag), `words` tokens form the verb (`UID FETCH`).
pub fn split_command(raw: &[u8], skip: usize, words: usize) -> (Option<String>, Option<String>) {
    let text = lossy_capped(raw);
    let mut rest = text.as_str();
    for _ in 0..skip {
        rest = rest.trim_start_matches(' ');
        rest = rest.find(' ').map_or("", |i| rest.get(i..).unwrap_or(""));
    }
    rest = rest.trim_start_matches(' ');
    let mut end = 0usize;
    let mut taken = 0usize;
    let bytes = rest.as_bytes();
    while taken < words.max(1) && end < bytes.len() {
        while end < bytes.len() && bytes.get(end) == Some(&b' ') {
            end = end.saturating_add(1);
        }
        while end < bytes.len() && bytes.get(end) != Some(&b' ') {
            end = end.saturating_add(1);
        }
        taken = taken.saturating_add(1);
    }
    let verb = rest.get(..end).unwrap_or("").trim();
    let arg = rest.get(end..).unwrap_or("").trim_start_matches(' ');
    (
        (!verb.is_empty()).then(|| verb.to_owned()),
        (!arg.is_empty()).then(|| arg.to_owned()),
    )
}

// ---------------------------------------------------------------------------------------------
// Stored messages
// ---------------------------------------------------------------------------------------------

/// A message a sink received: what the recording kept and its first bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CapturedMessage {
    /// SHA-256 (hex) the engine computed over the bytes it handed to the sink.
    pub key: String,
    /// The stored object, when the recording kept it.
    pub object: Option<StoredObject>,
    /// The message holds a persona password: its object is marked.
    pub holds_password: bool,
    /// The first bytes of the message (at most [`MAX_HEAD_BYTES`]).
    pub head: Vec<u8>,
    /// Principals whose mailbox received a copy (SMTP local delivery).
    pub delivered: Vec<String>,
}

/// Most bytes of a body held in memory until it is known whether it holds a password.
pub const MAX_HELD_BODY: usize = 1 << 20;
/// Bytes kept from the previous chunk so that a password split between two is still found.
const SCAN_OVERLAP: usize = 512;

/// Looks for a persona password in a body that arrives in chunks.
#[derive(Debug)]
pub struct PasswordScan {
    auth: Arc<HoneyAuth>,
    tail: Vec<u8>,
    found: bool,
}

impl PasswordScan {
    /// A scan for the passwords of `auth`'s accounts.
    pub fn new(auth: Arc<HoneyAuth>) -> Self {
        Self {
            auth,
            tail: Vec::new(),
            found: false,
        }
    }

    /// Looks at the next chunk; whether it, with the end of what came before, holds a
    /// password.
    pub fn feed(&mut self, chunk: &[u8]) -> bool {
        if chunk.is_empty() {
            return false;
        }
        let mut window = std::mem::take(&mut self.tail);
        window.extend_from_slice(chunk);
        let holds = self.auth.contains_password(&window);
        self.found |= holds;
        let keep = window.len().min(SCAN_OVERLAP);
        self.tail = window.split_off(window.len().saturating_sub(keep));
        holds
    }

    /// Whether a password was seen.
    pub fn found(&self) -> bool {
        self.found
    }
}

enum Held {
    Memory(Vec<u8>),
    Stream(Box<BodyWriter>),
    Lost,
}

/// A body stored in the recording with the access mark
/// ([`access`](crate::shared::access)) when it holds a persona password. The mark is part of
/// the label, which is fixed when storing begins: a body is therefore held in memory up to
/// [`MAX_HELD_BODY`] and stored once complete. A longer one is streamed, and only the event
/// that names it can say that it holds a password ([`MarkedBody::finish`]).
pub struct MarkedBody {
    recorder: SessionHandle,
    meta: BodyMeta,
    name: String,
    scan: PasswordScan,
    state: Held,
}

impl std::fmt::Debug for MarkedBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MarkedBody")
            .field("name", &self.name)
            .field("holds_password", &self.scan.found())
            .finish_non_exhaustive()
    }
}

impl MarkedBody {
    /// A body labelled `name` (which may be a name the client chose), with the role, stream
    /// and media type of `meta`.
    pub fn new(ctx: &SessionCtx, meta: BodyMeta, name: &str, auth: Arc<HoneyAuth>) -> Self {
        Self {
            recorder: ctx.recorder.clone(),
            meta,
            name: name.to_owned(),
            scan: PasswordScan::new(auth),
            state: Held::Memory(Vec::new()),
        }
    }

    /// Appends bytes. A storage failure is returned once; the body is then not stored.
    pub async fn write(&mut self, chunk: &[u8]) -> Result<(), RecorderError> {
        if !self.scan.found() {
            self.scan.feed(chunk);
        }
        match std::mem::replace(&mut self.state, Held::Lost) {
            Held::Memory(mut held) => {
                if held.len().saturating_add(chunk.len()) <= MAX_HELD_BODY {
                    held.extend_from_slice(chunk);
                    self.state = Held::Memory(held);
                    return Ok(());
                }
                let mut meta = self.meta.clone();
                meta.label = Some(access::escaped(&self.name));
                let mut writer = self.recorder.body_writer(meta).await?;
                writer.write(&held).await?;
                writer.write(chunk).await?;
                self.state = Held::Stream(Box::new(writer));
                Ok(())
            }
            Held::Stream(mut writer) => {
                writer.write(chunk).await?;
                self.state = Held::Stream(writer);
                Ok(())
            }
            Held::Lost => Err(RecorderError::AlreadyFinished),
        }
    }

    /// Commits the object; returns it and whether it holds a persona password (the event
    /// that names it then says `access: credential`).
    pub async fn finish(self) -> Result<(ArtifactEntry, bool), RecorderError> {
        let holds = self.scan.found();
        let entry = match self.state {
            Held::Memory(held) => {
                let mut meta = self.meta;
                meta.label = Some(access::label(&self.name, holds));
                self.recorder.store_body(meta, &held).await?
            }
            Held::Stream(writer) => writer.finish().await?,
            Held::Lost => return Err(RecorderError::AlreadyFinished),
        };
        Ok((entry, holds))
    }
}

/// Messages captured by a sink, waiting for the engine event that reports them.
#[derive(Debug, Default)]
pub struct ObjectSlot {
    pending: Mutex<VecDeque<CapturedMessage>>,
}

impl ObjectSlot {
    /// Remembers a message (the oldest is forgotten past a small bound).
    pub fn put(&self, m: CapturedMessage) {
        let mut p = self.pending.lock();
        if p.len() >= MAX_PENDING_OBJECTS {
            p.pop_front();
        }
        p.push_back(m);
    }

    /// The message whose engine digest is `key`, else the most recent one.
    pub fn take(&self, key: &str) -> Option<CapturedMessage> {
        let mut p = self.pending.lock();
        match p.iter().position(|m| m.key.eq_ignore_ascii_case(key)) {
            Some(i) => p.remove(i),
            None => p.pop_back(),
        }
    }
}

/// Stores one message in the recording and keeps its head for the event.
pub struct MessageCapture {
    body: Option<MarkedBody>,
    head: Vec<u8>,
}

impl std::fmt::Debug for MessageCapture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MessageCapture")
            .field("storing", &self.body.is_some())
            .field("head", &self.head.len())
            .finish()
    }
}

impl MessageCapture {
    /// A message labelled `label` (its origin). One that holds a password of `auth`'s
    /// accounts is marked ([`MarkedBody`]). When the recorder refuses it (body limit), the
    /// message is still received, only not stored.
    pub fn new(ctx: &SessionCtx, label: &str, auth: Arc<HoneyAuth>) -> Self {
        let mut meta = BodyMeta::new(BodyRole::Upload);
        meta.media_type = Some("message/rfc822".into());
        Self {
            body: Some(MarkedBody::new(ctx, meta, label, auth)),
            head: Vec::new(),
        }
    }

    /// Appends bytes. A storage failure stops storing, never the transfer.
    pub async fn write(&mut self, chunk: &[u8]) {
        let room = MAX_HEAD_BYTES.saturating_sub(self.head.len());
        if room > 0 {
            self.head
                .extend_from_slice(chunk.get(..room.min(chunk.len())).unwrap_or(&[]));
        }
        if let Some(body) = self.body.as_mut()
            && let Err(e) = body.write(chunk).await
        {
            tracing::debug!(error = %e, "message storage failed");
            self.body = None;
        }
    }

    /// Commits the stored object and returns it, whether it holds a password, and the
    /// message head.
    pub async fn finish(self) -> (Option<StoredObject>, bool, Vec<u8>) {
        let stored = match self.body {
            Some(body) => match body.finish().await {
                Ok((entry, holds)) => Some((
                    StoredObject {
                        sha256: entry.sha256.to_hex(),
                        size: entry.size,
                        truncated: entry.truncated,
                    },
                    holds,
                )),
                Err(e) => {
                    tracing::debug!(error = %e, "message not committed");
                    None
                }
            },
            None => None,
        };
        match stored {
            Some((object, holds)) => (Some(object), holds, self.head),
            None => (None, false, self.head),
        }
    }
}

/// The `rshoney.file` event of a stored message (dataset of uploaded artifacts);
/// `holds_password`: the object is marked.
pub fn file_event(
    ctx: &SessionCtx,
    via: &str,
    object: &StoredObject,
    name: Option<String>,
    holds_password: bool,
) -> Event {
    let mut extra = Map::new();
    if holds_password {
        extra.insert("access".into(), Value::String("credential".into()));
    }
    ctx.emitter.event(Payload::File(FileArtifact {
        file: File {
            name: name.clone(),
            size: Some(object.size),
            mime_type: Some("message/rfc822".into()),
            hash: Some(Hashes {
                sha256: Some(object.sha256.clone()),
                ..Hashes::default()
            }),
            ..File::default()
        },
        artifact: ArtifactDetail {
            origin: Some(ArtifactOrigin::Upload),
            names: name.map(|n| vec![n]),
            via: Some(via.to_owned()),
            object: Some(object.object_ref()),
            extra,
            ..ArtifactDetail::default()
        },
    }))
}

/// Header fields of a message, as far as its first bytes show them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MessageHead {
    /// Addresses of `From:`.
    pub from: Vec<String>,
    /// `Subject:`, undecoded.
    pub subject: Option<String>,
    /// `Message-ID:`.
    pub message_id: Option<String>,
    /// `X-Mailer:` or `User-Agent:`.
    pub x_mailer: Option<String>,
    /// `Content-Type:`.
    pub content_type: Option<String>,
}

/// Reads the header fields of `head` (the first bytes of a message). Bounded, lossy, never
/// fails: malformed input yields fewer fields.
pub fn parse_head(head: &[u8]) -> MessageHead {
    let end = find(head, b"\r\n\r\n")
        .or_else(|| find(head, b"\n\n"))
        .unwrap_or(head.len());
    let text = String::from_utf8_lossy(head.get(..end).unwrap_or(&[]));
    let mut fields: Vec<(String, String)> = Vec::new();
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.starts_with([' ', '\t']) {
            if let Some((_, v)) = fields.last_mut()
                && v.chars().count() < MAX_HEADER_VALUE
            {
                v.push(' ');
                v.push_str(line.trim());
            }
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            if fields.len() >= 256 {
                break;
            }
            fields.push((name.trim().to_owned(), value.trim().to_owned()));
        }
    }
    let get = |name: &str| {
        fields
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| crate::shared::text::cap(v, MAX_HEADER_VALUE))
    };
    MessageHead {
        from: get("from").map(|v| addresses(&v)).unwrap_or_default(),
        subject: get("subject"),
        message_id: get("message-id"),
        x_mailer: get("x-mailer").or_else(|| get("user-agent")),
        content_type: get("content-type"),
    }
}

/// Addresses in an address-list header value (bracketed when brackets are used).
fn addresses(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = value;
    while let Some(open) = rest.find('<') {
        let after = rest.get(open.saturating_add(1)..).unwrap_or("");
        let Some(close) = after.find('>') else { break };
        let a = after.get(..close).unwrap_or("").trim();
        if !a.is_empty() && out.len() < 16 {
            out.push(crate::shared::text::cap(a, 320));
        }
        rest = after.get(close.saturating_add(1)..).unwrap_or("");
    }
    if out.is_empty() {
        for part in value.split(',') {
            let a = part.trim();
            if a.contains('@') && out.len() < 16 {
                out.push(crate::shared::text::cap(a, 320));
            }
        }
    }
    out
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

// ---------------------------------------------------------------------------------------------
// Text
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_split_with_case_preserved() {
        assert_eq!(
            split_command(b"ehlo Client.Example", 0, 1),
            (Some("ehlo".into()), Some("Client.Example".into()))
        );
        assert_eq!(
            split_command(b"a1 uid fetch 1:* (FLAGS)", 1, 2),
            (Some("uid fetch".into()), Some("1:* (FLAGS)".into()))
        );
        assert_eq!(split_command(b"", 0, 1), (None, None));
        assert_eq!(split_command(b"a1", 1, 1), (None, None));
        assert_eq!(split_command(b"QUIT", 0, 1), (Some("QUIT".into()), None));
    }

    #[test]
    fn message_head_fields() {
        let h = parse_head(
            b"From: \"A, B\" <a@example.test>\r\nSubject: hello\r\n world\r\nMessage-ID: <x@y>\r\nUser-Agent: test/1\r\nContent-Type: text/plain\r\n\r\nFrom: not@header\r\n",
        );
        assert_eq!(h.from, vec!["a@example.test".to_owned()]);
        assert_eq!(h.subject.as_deref(), Some("hello world"));
        assert_eq!(h.message_id.as_deref(), Some("<x@y>"));
        assert_eq!(h.x_mailer.as_deref(), Some("test/1"));
        assert_eq!(h.content_type.as_deref(), Some("text/plain"));
        assert_eq!(parse_head(b"").from, Vec::<String>::new());
        assert_eq!(
            parse_head(b"From: x@y.test\n\n").from,
            vec!["x@y.test".to_owned()]
        );
    }

    #[test]
    fn raw_byte_arrays_become_text() {
        #[derive(serde::Serialize)]
        struct E {
            raw: Vec<u8>,
            n: u32,
        }
        let v = jsonify(&E {
            raw: b"ab\xffc".to_vec(),
            n: 3,
        });
        assert_eq!(v["raw"], Value::String("ab\u{fffd}c".into()));
        assert_eq!(v["n"], 3);
    }

    #[test]
    fn slot_matches_by_digest_then_recency() {
        let slot = ObjectSlot::default();
        for i in 0..6u8 {
            slot.put(CapturedMessage {
                key: format!("{i:064x}"),
                head: vec![i],
                ..CapturedMessage::default()
            });
        }
        assert_eq!(
            slot.take(&format!("{:064x}", 3)).map(|m| m.head),
            Some(vec![3])
        );
        assert_eq!(slot.take("nope").map(|m| m.head), Some(vec![5]));
        assert!(
            slot.take(&format!("{:064x}", 0))
                .is_some_and(|m| m.head != vec![0])
        );
    }

    fn scan() -> PasswordScan {
        let persona = rsh_core::persona::Persona::from_yaml_str(
            r#"
persona: gw
host: { hostname: gw }
os: { family: other, name: Demo, version: "1" }
timezone: UTC
install_date: 2025-01-01T00:00:00Z
last_boot: 2026-01-01T00:00:00Z
accounts:
  - { username: a, password: "Tulip-Harbour-42", role: user, honey: true, services: ["*"] }
"#,
        )
        .expect("persona");
        PasswordScan::new(Arc::new(HoneyAuth::from_persona(&persona)))
    }

    proptest::proptest! {
        #[test]
        fn a_password_is_found_however_the_stream_is_cut(
            before in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..1500),
            after in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..1500),
            cuts in proptest::collection::vec(1usize..700, 0..8),
        ) {
            let mut body = before;
            body.extend_from_slice(b"Tulip-Harbour-42");
            body.extend_from_slice(&after);
            let mut scan = scan();
            let mut rest = body.as_slice();
            for n in cuts {
                let (chunk, tail) = rest.split_at(n.min(rest.len()));
                scan.feed(chunk);
                rest = tail;
            }
            scan.feed(rest);
            proptest::prop_assert!(scan.found());
        }

        #[test]
        fn text_helpers_never_panic(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..4096)) {
            let _ = parse_head(&bytes);
            let _ = split_command(&bytes, 1, 2);
            let s = lossy_capped(&bytes);
            proptest::prop_assert!(s.chars().count() <= MAX_EVENT_TEXT);
        }
    }
}
