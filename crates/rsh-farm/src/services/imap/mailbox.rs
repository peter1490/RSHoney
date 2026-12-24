//! What the IMAP and POP3 services share: their descriptor, the decoy's mail store, the
//! engine handler with its event translation, and the instance (build and serve). The POP3
//! service and SMTP local delivery import it from here.
//!
//! | Engine event | rsh-core event |
//! |---|---|
//! | `command`, with the effects it produced (folder listed, selected, messages read, search, flags, expunge, copy, append, IDLE, ID, ENABLE, STARTTLS outcome) | `rshoney.line` (`effects`) |
//! | `appended` | also `rshoney.file` for the message stored in the recording |
//! | `credential`, `auth_aborted` with a user name | `rshoney.credential` |
//! | `anomaly`, `error_limit_reached` | `rshoney.anomaly` |
//! | `client_profile` | `rshoney.line` with `state: client_profile` |
//!
//! The mail store is one [`MemoryStore`] per decoy version (decoy id and profile binding) and
//! seed (and bounds): every surface of that version that names the same seed (IMAP, IMAPS,
//! POP3, POP3S, SMTP delivery) shares it, and it lives as long as one of them is built, so a
//! principal's changes persist across sessions and protocols for the life of the node.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, LazyLock, Weak};

use parking_lot::Mutex;
use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, BoxedIo, ConnInfo, TlsUpgrader, TokenExchangeFactory,
};
use rsh_core::event::{HoneytokenAction, HoneytokenDetail, HoneytokenKind, LineDetail, Payload};
use rsh_core::ids::HoneytokenId;
use rsh_proto_mailbox::{
    AppendInfo, AppendOutcome, AppendSink, AppendWriter, ImapPersona, MailStore, MailboxEvent,
    MailboxEventKind, MailboxHandler, MechanismKind, MemoryStore, Pop3Persona, SinkError,
    StoreLimits, StoreSeed, UidRange,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::catalog::world::DecoyWorld;
use crate::catalog::world::mail::{self, MailTokens, WorldMail};
use crate::services::{DecoyContext, SessionCtx, SessionEnd};
use crate::shared::auth::HoneyAuth;
use crate::shared::credentials::credential_event;
use crate::shared::mail::check_hostname;
use crate::shared::mail::{
    BridgeLimits, CapturedMessage, EVENT_QUEUE, EventPump, MessageCapture, ObjectSlot, StartTls,
    SurfaceOverride, SurfaceTls, TlsRef, aborted_credential, anomaly_event, any_account_for,
    capped_str, close_reason, count_request, descriptor_text, file_event, implicit_handshake,
    jsonify, label, line_event, load_descriptor, lossy_capped, ntlm_factory, parse_descriptor,
    resolve_tls, split_command,
};
use crate::shared::redact::{Held, is_auth_verb};

/// Descriptor kind of mailbox seeds (`rsh_proto_mailbox::StoreSeed` documents).
pub const SEED_KIND: &str = "mailbox-seed";
/// Effects attached to one command event.
const MAX_EFFECTS: usize = 16;

/// The IMAP or POP3 service descriptor: `descriptor("imap" | "pop3", <profile name>)`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxDescriptor {
    /// Engine persona (descriptor kind `imap-persona` or `pop3-persona`).
    pub persona: String,
    /// Overrides by surface protocol (`imap`, `imaps`, `pop3`, `pop3s`).
    #[serde(default)]
    pub by_protocol: BTreeMap<String, SurfaceOverride>,
    /// TLS for STARTTLS/STLS, and for implicit TLS when the surface has no `tls` block.
    #[serde(default)]
    pub tls: Option<TlsRef>,
    /// NTLM persona, required when the engine persona offers a token-exchange mechanism.
    #[serde(default)]
    pub ntlm_persona: Option<String>,
    /// Mailbox seed (descriptor kind `mailbox-seed`).
    pub store: String,
    /// Bounds of the store's per-principal overlay.
    pub store_limits: StoreLimits,
    /// Event bridge bounds.
    #[serde(default)]
    pub bridge: BridgeLimits,
    /// Let IMAP clients turn on COMPRESS=DEFLATE (RFC 4978) when the engine persona describes
    /// it. Off by default: the capability is withdrawn from the persona's lists and COMPRESS
    /// is answered as an unknown command, so the session's bytes stay readable in the
    /// recording.
    #[serde(default)]
    pub allow_compress: bool,
}

/// Removes COMPRESS (RFC 4978) from an IMAP persona: its responses and every advertised
/// `COMPRESS=` capability. Returns whether the persona offered it.
fn withdraw_compress(p: &mut ImapPersona) -> bool {
    let is_compress = |c: &String| {
        c.get(..9)
            .is_some_and(|head| head.eq_ignore_ascii_case("COMPRESS="))
    };
    let caps = &mut p.capabilities;
    let mut offered = p.compress.take().is_some();
    for list in [&mut caps.plain, &mut caps.tls, &mut caps.authenticated]
        .into_iter()
        .chain(caps.tls_authenticated.as_mut())
    {
        let before = list.len();
        list.retain(|c| !is_compress(c));
        offered |= list.len() != before;
    }
    offered
}

/// The protocol of a mailbox service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    /// IMAP4rev1 (`imap`, `imaps`).
    Imap,
    /// POP3 (`pop3`, `pop3s`).
    Pop3,
}

impl Proto {
    /// Engine service name (persona accounts list it; events carry it).
    pub fn service(self) -> &'static str {
        match self {
            Proto::Imap => "imap",
            Proto::Pop3 => "pop3",
        }
    }

    fn persona_kind(self) -> &'static str {
        match self {
            Proto::Imap => "imap-persona",
            Proto::Pop3 => "pop3-persona",
        }
    }

    fn implicit(self) -> &'static [&'static str] {
        match self {
            Proto::Imap => &["imaps"],
            Proto::Pop3 => &["pop3s"],
        }
    }

    fn recording_label(self) -> &'static str {
        match self {
            Proto::Imap => "imap-append",
            Proto::Pop3 => "pop3-append",
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The shared store
// ---------------------------------------------------------------------------------------------

struct StoreEntry {
    decoy: String,
    seed: String,
    key: String,
    accounts: Vec<String>,
    has_default: bool,
    tokens: Arc<MailTokens>,
    store: Weak<MemoryStore>,
}

/// Live stores by decoy version, seed name, seed digest and bounds.
static STORES: LazyLock<Mutex<Vec<StoreEntry>>> = LazyLock::new(|| Mutex::new(Vec::new()));

/// A store and what its seed contains.
#[derive(Clone)]
pub struct SharedStore {
    /// The store.
    pub store: Arc<MemoryStore>,
    /// Seeded accounts (principals).
    pub accounts: Vec<String>,
    /// The seed shows a default account to principals it does not list.
    pub has_default: bool,
    /// Honeytokens held by messages of the decoy's world.
    pub tokens: Arc<MailTokens>,
}

/// The decoy version's store for seed `seed` with `limits` (the live one when another surface
/// already built it, else a new one), and the principals that can read it: the seeded
/// accounts and every principal the persona's accounts yield for IMAP or POP3.
pub fn delivery_store(
    ctx: &DecoyContext<'_>,
    seed: &str,
    limits: &StoreLimits,
    warnings: &mut Vec<String>,
) -> Result<(Arc<MemoryStore>, Vec<String>), String> {
    let shared = open_store(ctx, seed, limits, warnings)?;
    let mut readers = shared.accounts;
    for service in [Proto::Imap.service(), Proto::Pop3.service()] {
        for p in principals(ctx, service) {
            if !readers.contains(&p) {
                readers.push(p);
            }
        }
    }
    Ok((shared.store, readers))
}

fn open_store(
    ctx: &DecoyContext<'_>,
    seed: &str,
    limits: &StoreLimits,
    warnings: &mut Vec<String>,
) -> Result<SharedStore, String> {
    let (text, digest) = descriptor_text(ctx, SEED_KIND, seed)?;
    let context = |e: String| format!("descriptor {SEED_KIND}/{seed}: {e}");
    let mut document: serde_yaml_ng::Value = parse_descriptor(&text).map_err(context)?;
    let world = document.as_mapping_mut().and_then(|m| m.remove("world"));
    // World content also depends on the persona and its world.
    let digest = match world {
        Some(_) => format!("{digest}+{}", ctx.persona.digest),
        None => digest,
    };
    let key = format!(
        "{digest}:{}",
        serde_json::to_string(limits).unwrap_or_default()
    );
    // One store per decoy version: the decoy id and the profile binding (`name@version`).
    let decoy = format!("{}/{}", ctx.decoy.id, ctx.binding.profile);
    let mut stores = STORES.lock();
    stores.retain(|e| e.store.strong_count() > 0);
    if let Some((e, store)) = stores
        .iter()
        .filter(|e| e.decoy == decoy && e.seed == seed && e.key == key)
        .find_map(|e| e.store.upgrade().map(|s| (e, s)))
    {
        return Ok(SharedStore {
            store,
            accounts: e.accounts.clone(),
            has_default: e.has_default,
            tokens: e.tokens.clone(),
        });
    }
    if stores.iter().any(|e| e.decoy == decoy && e.seed == seed) {
        warnings.push(format!(
            "another service of this decoy version serves mail store {seed} with different \
             contents or limits: mailboxes are not shared between them"
        ));
    }
    let (parsed, tokens) = match world {
        None => (
            parse_descriptor::<StoreSeed>(&text).map_err(context)?,
            MailTokens::new(),
        ),
        Some(world) => {
            let parsed: StoreSeed =
                serde_yaml_ng::from_value(document).map_err(|e| context(e.to_string()))?;
            let world: WorldMail =
                serde_yaml_ng::from_value(world).map_err(|e| context(format!("world: {e}")))?;
            add_world(ctx, parsed, &world).map_err(|e| context(format!("world: {e}")))?
        }
    };
    let tokens = Arc::new(tokens);
    let store = Arc::new(
        MemoryStore::new(&parsed, limits.clone())
            .map_err(|e| format!("mailbox seed {seed}: {e}"))?,
    );
    let accounts: Vec<String> = parsed.accounts.keys().cloned().collect();
    let has_default = parsed.default_account.is_some();
    stores.push(StoreEntry {
        decoy,
        seed: seed.to_owned(),
        key,
        accounts: accounts.clone(),
        has_default,
        tokens: tokens.clone(),
        store: Arc::downgrade(&store),
    });
    Ok(SharedStore {
        store,
        accounts,
        has_default,
        tokens,
    })
}

/// `seed` with the mailboxes of the decoy's world, and the honeytokens their messages hold.
/// A folder the seed lists wins over the world's.
fn add_world(
    ctx: &DecoyContext<'_>,
    mut seed: StoreSeed,
    spec: &WorldMail,
) -> Result<(StoreSeed, MailTokens), String> {
    let view = DecoyWorld::open(&ctx.persona.persona, ctx.catalog)?;
    let content = mail::content(&view, spec)?;
    let mut tokens = content.tokens;
    tokens.retain(|(principal, folder), _| {
        !seed.accounts.get(principal).is_some_and(|a| {
            a.folders
                .iter()
                .any(|f| f.name.eq_ignore_ascii_case(folder))
        })
    });
    mail::merge_accounts(&mut seed.accounts, content.accounts);
    Ok((seed, tokens))
}

/// Principals the decoy's accounts yield for `service` (as [`crate::shared::auth::HoneyAuth`]
/// names them).
fn principals(ctx: &DecoyContext<'_>, service: &str) -> Vec<String> {
    ctx.persona
        .persona
        .accounts
        .iter()
        .filter(|a| {
            !a.disabled
                && a.services
                    .iter()
                    .any(|s| s == "*" || s.eq_ignore_ascii_case(service))
        })
        .map(|a| match &a.domain {
            Some(d) => format!("{d}\\{}", a.username),
            None => a.username.clone(),
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Instance
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
enum Engine {
    Imap(Arc<ImapPersona>),
    Pop3(Arc<Pop3Persona>),
}

/// One built IMAP or POP3 surface.
pub struct MailboxInstance {
    proto: Proto,
    engine: Engine,
    profile: String,
    tls: SurfaceTls,
    ntlm: Option<Arc<dyn TokenExchangeFactory>>,
    auth: Arc<HoneyAuth>,
    store: Arc<MemoryStore>,
    tokens: Arc<MailTokens>,
    bridge: BridgeLimits,
    warnings: Vec<String>,
}

impl std::fmt::Debug for MailboxInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailboxInstance")
            .field("proto", &self.proto)
            .field("profile", &self.profile)
            .field("tls", &self.tls.tls.is_some())
            .field("implicit_tls", &self.tls.implicit)
            .field("ntlm", &self.ntlm.is_some())
            .finish_non_exhaustive()
    }
}

fn token_mechanisms(m: &BTreeMap<String, MechanismKind>) -> Vec<String> {
    m.iter()
        .filter(|(_, k)| matches!(k, MechanismKind::TokenExchange { .. }))
        .map(|(n, _)| n.clone())
        .collect()
}

fn first_word_is(line: &str, word: &str) -> bool {
    line.split_whitespace()
        .next()
        .is_some_and(|w| w.eq_ignore_ascii_case(word))
}

impl MailboxInstance {
    /// Builds the instance of `proto` for one surface.
    pub fn build(ctx: &DecoyContext<'_>, proto: Proto) -> Result<Self, String> {
        let mut warnings = Vec::new();
        let service = proto.service();
        let profile = ctx.binding.profile.name();
        let desc: MailboxDescriptor = load_descriptor(ctx, service, profile)?;
        let over = desc
            .by_protocol
            .iter()
            .find(|(p, _)| p.eq_ignore_ascii_case(&ctx.surface.protocol))
            .map(|(_, o)| o);
        let persona_name = over
            .and_then(|o| o.persona.as_deref())
            .unwrap_or(&desc.persona);
        let (engine, in_band, offered, hostname, any_mechanism) = match proto {
            Proto::Imap => {
                let mut p: ImapPersona = load_descriptor(ctx, proto.persona_kind(), persona_name)?;
                if !desc.allow_compress && withdraw_compress(&mut p) {
                    warnings.push(format!(
                        "IMAP persona {persona_name} offers COMPRESS but the descriptor does not                          set allow_compress: COMPRESS=DEFLATE is withdrawn and the command                          answered as unknown"
                    ));
                }
                p.validate()
                    .map_err(|e| format!("IMAP persona {persona_name}: {e}"))?;
                let c = &p.capabilities;
                let in_band = c
                    .plain
                    .iter()
                    .chain(c.authenticated.iter())
                    .any(|l| first_word_is(l, "STARTTLS"));
                let offered = token_mechanisms(&p.auth.mechanisms);
                let host = p.identity.hostname.clone();
                (Engine::Imap(Arc::new(p)), in_band, offered, host, true)
            }
            Proto::Pop3 => {
                let p: Pop3Persona = load_descriptor(ctx, proto.persona_kind(), persona_name)?;
                p.validate()
                    .map_err(|e| format!("POP3 persona {persona_name}: {e}"))?;
                let in_band = p
                    .capabilities
                    .authorization
                    .iter()
                    .any(|t| first_word_is(t.source(), "STLS"));
                let offered = token_mechanisms(&p.auth.mechanisms);
                let host = p.identity.hostname.clone();
                (Engine::Pop3(Arc::new(p)), in_band, offered, host, true)
            }
        };
        let tls = resolve_tls(
            ctx,
            proto.implicit(),
            over.and_then(|o| o.tls.as_ref()),
            desc.tls.as_ref(),
            &mut warnings,
        )?;
        if in_band && tls.tls.is_none() {
            return Err(format!(
                "{} persona {persona_name} advertises an in-band TLS upgrade but neither the surface nor the service descriptor names TLS",
                service.to_ascii_uppercase()
            ));
        }
        let auth = Arc::new(ctx.auth.clone());
        let ntlm = ntlm_factory(
            ctx,
            desc.ntlm_persona.as_deref(),
            &offered,
            auth.clone(),
            tls.tls.as_deref(),
            &mut warnings,
        )?;
        if any_mechanism && !any_account_for(ctx, service) {
            warnings.push(format!(
                "no persona account accepts {service}: every login fails"
            ));
        }
        check_hostname(ctx, &service.to_ascii_uppercase(), &hostname, &mut warnings);
        let shared = open_store(ctx, &desc.store, &desc.store_limits, &mut warnings)?;
        let principals = principals(ctx, service);
        for a in &shared.accounts {
            if !principals.iter().any(|p| p == a) {
                warnings.push(format!(
                    "mailbox seed {} has account {a}, which no {service} login yields",
                    desc.store
                ));
            }
        }
        if !shared.has_default {
            for p in &principals {
                if !shared.accounts.iter().any(|a| a == p) {
                    warnings.push(format!(
                        "{service} principal {p} has no seeded mailbox: it sees an empty INBOX"
                    ));
                }
            }
        }
        Ok(Self {
            proto,
            engine,
            profile: ctx.binding.profile.to_string(),
            tls,
            ntlm,
            auth,
            store: shared.store,
            tokens: shared.tokens,
            bridge: desc.bridge,
            warnings,
        })
    }

    /// Profile reference stamped on events.
    pub fn profile(&self) -> Option<String> {
        Some(self.profile.clone())
    }

    /// Build warnings.
    pub fn warnings(&self) -> Vec<String> {
        self.warnings.clone()
    }

    /// Serves one session.
    pub fn serve(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> BoxFuture<'static, SessionEnd> {
        Box::pin(self.serve_session(io, ctx))
    }

    async fn serve_session(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> SessionEnd {
        let (pump, task) = EventPump::start(&ctx, self.bridge.event_queue, EVENT_QUEUE);
        let (io, conn) = match (&self.tls.tls, self.tls.implicit) {
            (Some(tls), true) => match implicit_handshake(tls, io, &ctx, pump.as_ref()).await {
                Ok(v) => v,
                Err(end) => {
                    pump.finish(task).await;
                    return end;
                }
            },
            _ => (io, ctx.emitter.conn()),
        };
        let upgrader = match (&self.tls.tls, self.tls.implicit) {
            (Some(t), false) => Some(StartTls::new(t.clone(), ctx.clone(), pump.clone())),
            _ => None,
        };
        let session = Arc::new(MailboxSession {
            inst: self.clone(),
            ctx: ctx.clone(),
            pump: pump.clone(),
            upgrader,
            appends: AppendCapture {
                ctx: ctx.clone(),
                slot: Arc::new(ObjectSlot::default()),
                label: self.proto.recording_label(),
                auth: self.auth.clone(),
            },
            state: Mutex::new(State::default()),
        });
        let handler = session.clone() as Arc<dyn MailboxHandler>;
        let result = match &self.engine {
            Engine::Imap(p) => {
                rsh_proto_mailbox::imap::serve_connection(
                    io,
                    conn,
                    p.clone(),
                    handler,
                    ctx.env.clone(),
                )
                .await
            }
            Engine::Pop3(p) => {
                rsh_proto_mailbox::pop3::serve_connection(
                    io,
                    conn,
                    p.clone(),
                    handler,
                    ctx.env.clone(),
                )
                .await
            }
        };
        session.finish();
        drop(session);
        pump.finish(task).await;
        match result {
            Ok(summary) => SessionEnd {
                close_reason: close_reason(&summary.end_reason, ctx.cancel.is_cancelled()),
                tls_upgraded: summary.tls.is_some(),
            },
            Err(e) => {
                tracing::warn!(error = %e, "mailbox persona refused at session start");
                SessionEnd::reason("engine_error")
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------------------------

/// Appended messages stream into the recording.
struct AppendCapture {
    ctx: SessionCtx,
    slot: Arc<ObjectSlot>,
    label: &'static str,
    auth: Arc<HoneyAuth>,
}

struct AppendMessage {
    capture: MessageCapture,
    slot: Arc<ObjectSlot>,
}

impl AppendSink for AppendCapture {
    fn open<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _info: &'a AppendInfo,
    ) -> BoxFuture<'a, Result<Box<dyn AppendWriter>, SinkError>> {
        Box::pin(async move {
            let capture = MessageCapture::new(&self.ctx, self.label, self.auth.clone());
            Ok(Box::new(AppendMessage {
                capture,
                slot: self.slot.clone(),
            }) as Box<dyn AppendWriter>)
        })
    }
}

impl AppendWriter for AppendMessage {
    fn write<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            self.capture.write(chunk).await;
            Ok(())
        })
    }

    fn finish(self: Box<Self>, outcome: AppendOutcome) -> BoxFuture<'static, ()> {
        let me = *self;
        Box::pin(async move {
            let (object, holds_password, head) = me.capture.finish().await;
            me.slot.put(CapturedMessage {
                key: outcome.sha256,
                object,
                holds_password,
                head,
                delivered: Vec::new(),
            });
        })
    }
}

#[derive(Debug, Default)]
struct State {
    sequence: u64,
    effects: Vec<Value>,
    /// Anomalies of the command being read.
    held: Held,
    /// The engine said that what follows is not answered.
    unanswered: bool,
    /// The principal logged in.
    principal: Option<String>,
    /// Honeytokens already reported in this session.
    reported_tokens: BTreeSet<String>,
}

/// The engine's handler for one session.
struct MailboxSession {
    inst: Arc<MailboxInstance>,
    ctx: SessionCtx,
    pump: Arc<EventPump>,
    upgrader: Option<StartTls>,
    appends: AppendCapture,
    state: Mutex<State>,
}

impl MailboxSession {
    fn service(&self) -> &'static str {
        self.inst.proto.service()
    }

    /// Publishes the held anomalies; `secret`: their command carried a password.
    fn release(&self, secret: bool) {
        let reported = self.ctx.emitter.reported();
        let held = self.state.lock().held.release(secret, reported);
        held.into_iter().for_each(|e| self.pump.push(e));
    }

    /// Effects reported after the last command (the connection ended first).
    fn finish(&self) {
        self.release(false);
        let effects = std::mem::take(&mut self.state.lock().effects);
        if effects.is_empty() {
            return;
        }
        let mut line = LineDetail {
            protocol: Some(self.service().into()),
            state: Some("session_end".into()),
            ..LineDetail::default()
        };
        line.extra.insert("effects".into(), Value::Array(effects));
        self.pump.push(line_event(&self.ctx, line, None));
    }

    /// Reports the honeytokens of the messages whose content was sent, once each.
    fn honeytokens_read(&self, folder: &str, uids: &[UidRange]) {
        let mut st = self.state.lock();
        let Some(principal) = st.principal.clone() else {
            return;
        };
        let Some(by_uid) = self.inst.tokens.get(&(principal, folder.to_lowercase())) else {
            return;
        };
        let mut found = Vec::new();
        for (uid, tokens) in by_uid {
            if !uids.iter().any(|r| (r.first..=r.last).contains(uid)) {
                continue;
            }
            for (id, kind) in tokens {
                if st.reported_tokens.insert(id.clone()) {
                    found.push((*uid, id, *kind));
                }
            }
        }
        drop(st);
        for (uid, id, kind) in found {
            let mut d = HoneytokenDetail {
                id: id.parse::<HoneytokenId>().ok().map(|_| id.clone()),
                kind: kind.parse::<HoneytokenKind>().ok(),
                action: Some(HoneytokenAction::Emitted),
                planted_decoy: Some(self.ctx.conn.decoy_id.clone()),
                planted_session: Some(self.ctx.conn.session_id.clone()),
                planted_in: Some(capped_str(&format!("mail/{folder}/{uid}"))),
                ..HoneytokenDetail::default()
            };
            d.extra
                .insert("token_ref".into(), Value::String(capped_str(id)));
            d.extra
                .insert("token_kind".into(), Value::String(kind.into()));
            self.pump
                .push(self.ctx.emitter.event(Payload::Honeytoken(d)));
        }
    }

    fn effect(&self, value: Value) {
        let mut st = self.state.lock();
        if st.effects.len() < MAX_EFFECTS {
            st.effects.push(value);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn command(
        &self,
        tag: Option<&String>,
        verb: &str,
        raw: &[u8],
        length: u64,
        redacted: bool,
        literals: u32,
        status: Option<&String>,
        code: Option<&String>,
    ) {
        count_request(&self.ctx);
        let words = verb.split(' ').filter(|w| !w.is_empty()).count().max(1);
        let (sent, argument) = split_command(raw, usize::from(tag.is_some()), words);
        let mut st = self.state.lock();
        let seq = st.sequence;
        st.sequence = st.sequence.saturating_add(1);
        let effects = std::mem::take(&mut st.effects);
        let unanswered = st.unanswered;
        drop(st);
        let mut line = LineDetail {
            protocol: Some(self.service().into()),
            verb: sent.or_else(|| (!verb.is_empty()).then(|| verb.to_owned())),
            argument,
            tag: tag.map(|t| lossy_capped(t.as_bytes())),
            raw: Some(lossy_capped(raw)),
            sequence: Some(seq),
            ..LineDetail::default()
        };
        let extra = &mut line.extra;
        extra.insert("command".into(), Value::String(verb.to_owned()));
        extra.insert("status".into(), json!(status));
        if let Some(c) = code {
            extra.insert("code".into(), Value::String(lossy_capped(c.as_bytes())));
        }
        extra.insert("length".into(), json!(length));
        if literals > 0 {
            extra.insert("literals".into(), json!(literals));
        }
        if redacted {
            extra.insert("redacted".into(), Value::Bool(true));
        }
        if unanswered {
            extra.insert("answered".into(), Value::Bool(false));
        }
        if !effects.is_empty() {
            extra.insert("effects".into(), Value::Array(effects));
        }
        self.pump.push(line_event(&self.ctx, line, None));
    }

    fn on(&self, kind: &MailboxEventKind) {
        let ctx = &self.ctx;
        let service = self.service();
        match kind {
            MailboxEventKind::Command {
                tag,
                verb,
                raw,
                length,
                redacted,
                literals,
                status,
                code,
            } => {
                self.release(*redacted || is_auth_verb(verb));
                self.command(
                    tag.as_ref(),
                    verb,
                    raw,
                    *length,
                    *redacted,
                    *literals,
                    status.as_ref(),
                    code.as_ref(),
                );
            }
            MailboxEventKind::Credential {
                credential,
                authzid,
                decision,
            } => {
                let unanswered = self.state.lock().unanswered;
                if let AuthDecision::Accept { principal } = decision
                    && !unanswered
                {
                    self.state.lock().principal = Some(principal.clone());
                }
                let mut extra = Map::new();
                if let Some(z) = authzid {
                    extra.insert("authzid".into(), Value::String(capped_str(z)));
                }
                if unanswered {
                    extra.insert("answered".into(), Value::Bool(false));
                }
                // Nothing was decided for a client that could not be answered.
                let decision = (!unanswered).then_some(decision);
                self.pump.push(credential_event(
                    ctx,
                    &self.inst.auth,
                    service,
                    credential,
                    decision,
                    extra,
                ));
            }
            MailboxEventKind::Unanswered { .. } => self.state.lock().unanswered = true,
            MailboxEventKind::AuthAborted {
                mechanism,
                username,
            } => {
                if let Some(u) = username {
                    self.pump.push(credential_event(
                        ctx,
                        &self.inst.auth,
                        service,
                        &aborted_credential(mechanism, u),
                        None,
                        Map::new(),
                    ));
                }
            }
            MailboxEventKind::Appended { sha256, .. } => {
                self.effect(jsonify(kind));
                if let Some(m) = self.appends.slot.take(sha256)
                    && let Some(o) = &m.object
                {
                    self.pump
                        .push(file_event(ctx, service, o, None, m.holds_password));
                }
            }
            MailboxEventKind::Anomaly {
                kind: anomaly,
                detail,
                raw,
            } => {
                let event = anomaly_event(ctx, service, &label(anomaly), detail, raw.as_deref());
                let now =
                    self.state
                        .lock()
                        .held
                        .hold(event, raw.as_deref(), self.ctx.emitter.reported());
                if let Some(e) = now {
                    self.pump.push(e);
                }
            }
            MailboxEventKind::ErrorLimitReached { errors } => self.pump.push(anomaly_event(
                ctx,
                service,
                "error_limit_reached",
                &format!("{errors} errors counted"),
                None,
            )),
            MailboxEventKind::ClientProfile(p) => {
                let mut line = LineDetail {
                    protocol: Some(service.into()),
                    state: Some("client_profile".into()),
                    ..LineDetail::default()
                };
                line.extra.insert("client_profile".into(), jsonify(p));
                self.pump.push(line_event(ctx, line, None));
            }
            MailboxEventKind::SessionStart { .. } | MailboxEventKind::SessionEnd(_) => {}
            MailboxEventKind::MessagesRead {
                folder,
                uids,
                content_bytes,
                ..
            } => {
                self.effect(jsonify(kind));
                if *content_bytes > 0 {
                    self.honeytokens_read(folder, uids);
                }
            }
            MailboxEventKind::StartTls(_)
            | MailboxEventKind::ClientId { .. }
            | MailboxEventKind::Enabled { .. }
            | MailboxEventKind::FolderList { .. }
            | MailboxEventKind::FolderStatus { .. }
            | MailboxEventKind::FolderSelected { .. }
            | MailboxEventKind::Search { .. }
            | MailboxEventKind::FlagsChanged { .. }
            | MailboxEventKind::Expunged { .. }
            | MailboxEventKind::Copied { .. }
            | MailboxEventKind::FolderChanged { .. }
            | MailboxEventKind::Idle { .. } => self.effect(jsonify(kind)),
        }
    }
}

impl MailboxHandler for MailboxSession {
    fn on_event(&self, _conn: &ConnInfo, event: &MailboxEvent) {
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

    fn mail_store(&self) -> &dyn MailStore {
        self.inst.store.as_ref()
    }

    fn append_sink(&self) -> &dyn AppendSink {
        &self.appends
    }

    fn shutdown_signal(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.ctx.cancel.cancelled())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/svc-mail")
            .join(name);
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    #[test]
    fn protocol_tables() {
        assert_eq!(Proto::Imap.service(), "imap");
        assert_eq!(Proto::Pop3.service(), "pop3");
        assert_eq!(Proto::Imap.persona_kind(), "imap-persona");
        assert_eq!(Proto::Pop3.persona_kind(), "pop3-persona");
        assert_eq!(Proto::Imap.implicit(), &["imaps"]);
        assert_eq!(Proto::Pop3.implicit(), &["pop3s"]);
        assert_ne!(Proto::Imap.recording_label(), Proto::Pop3.recording_label());
    }

    #[test]
    fn descriptor_fixtures_parse() {
        let imap: MailboxDescriptor = parse_descriptor(&fixture("illustrative-imap-service.yaml"))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(imap.persona, "illustrative-imap-a");
        assert_eq!(
            imap.ntlm_persona.as_deref(),
            Some("illustrative-standalone-server")
        );
        assert_eq!(imap.bridge, BridgeLimits::default());
        let pop3: MailboxDescriptor = parse_descriptor(&fixture("illustrative-pop3-service.yaml"))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(pop3.store, imap.store);
        assert_eq!(pop3.store_limits, imap.store_limits);
        assert!(pop3.ntlm_persona.is_none());
    }

    #[test]
    fn descriptor_requires_store_and_refuses_unknown_fields() {
        let base = "persona: p\nstore: s\nstore_limits:\n  max_principals: 1\n  \
                    append_bytes_per_principal: 1\n  folders_per_principal: 1\n  \
                    messages_per_folder: 1\n  keywords_per_folder: 1\n  \
                    flags_per_message: 1\n  folder_name_max: 1\n";
        let ok: Result<MailboxDescriptor, _> = parse_descriptor(base);
        assert!(ok.is_ok(), "{ok:?}");
        let unknown: Result<MailboxDescriptor, _> = parse_descriptor(&format!("{base}relay: x\n"));
        assert!(unknown.is_err());
        let no_store: Result<MailboxDescriptor, _> = parse_descriptor("persona: p\n");
        assert!(no_store.is_err());
        let override_: Result<MailboxDescriptor, _> = parse_descriptor(&format!(
            "{base}by_protocol:\n  imaps:\n    persona: q\n    tls:\n      tls_persona: t\n      certificate: c\n"
        ));
        let d = override_.unwrap_or_else(|e| panic!("{e}"));
        let o = d
            .by_protocol
            .get("imaps")
            .unwrap_or_else(|| panic!("override"));
        assert_eq!(o.persona.as_deref(), Some("q"));
        assert_eq!(o.tls.as_ref().map(|t| t.certificate.as_str()), Some("c"));
    }

    #[test]
    fn token_exchange_mechanisms_are_found() {
        let m: BTreeMap<String, MechanismKind> = serde_yaml_ng::from_str(
            "PLAIN: { kind: plain }\nNTLM: { kind: token_exchange, mechanism: ntlm }\n\
             CRAM-MD5: { kind: cram_md5 }\n",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(token_mechanisms(&m), vec!["NTLM".to_string()]);
        assert!(token_mechanisms(&BTreeMap::new()).is_empty());
    }

    #[test]
    fn capability_words_match_whole_and_case_insensitively() {
        assert!(first_word_is("STARTTLS", "STARTTLS"));
        assert!(first_word_is("stls", "STLS"));
        assert!(first_word_is("SASL PLAIN LOGIN", "SASL"));
        assert!(!first_word_is("STARTTLSX", "STARTTLS"));
        assert!(!first_word_is("", "STLS"));
    }
}
