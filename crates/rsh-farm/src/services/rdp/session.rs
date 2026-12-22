//! One RDP session: the engine handler, the TLS upgrader with handshake capture, and the task
//! that turns engine events into farm events.

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

use parking_lot::Mutex;
use rsh_base::{
    AuthPolicy, BoxFuture, BoxedIo, ConnInfo, TlsSummary, TlsUpgrader, TokenExchangeFactory,
    UpgradeError,
};
use rsh_core::event::{Event, Payload, RdpDetail};
use rsh_proto_rdp::events::Stage;
use rsh_proto_rdp::{RdpEvent, RdpExtensionEvent, RdpHandler, RdpSummary, SecurityProtocol};
use rsh_recorder::BodyRole;
use rsh_tls::{PrivateKey, ServerIdentity, SessionCache, TlsPersona};
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;

use crate::metrics::Metrics;
use crate::services::SessionCtx;
use crate::shared::auth::HoneyAuth;
use crate::shared::boxed::{self, boxed};
use crate::shared::text::bounded_json;
use crate::shared::tls::{
    Captured, DEFAULT_SESSION_CACHE, HandshakeCapture, TlsChannelBindings, tls_payload,
};
use crate::shared::windows::{
    Bridge, Budget, anomaly_event, capped_str, count_request, credential_event, hex_capped, label,
    store_object,
};

/// Engine name in events.
pub const SERVICE: &str = rsh_proto_rdp::SERVICE;
/// Name of the engine-to-bus queue in `events_dropped` events.
pub const QUEUE: &str = "rdp-bridge";
/// Name of the per-session budget in `events_dropped` events.
pub const BUDGET: &str = "rdp-session-budget";
/// Bytes of a Connection Request or CredSSP message copied into its event as hex.
const EXCERPT: usize = 512;
/// Longest serialised engine value (capability sets, RDSTLS requests) copied into an event.
const MAX_VALUE_JSON: usize = 16 * 1024;

/// What the engine and the TLS layer report.
#[derive(Debug)]
pub enum Work {
    /// An engine event.
    Rdp(Box<RdpEvent>),
    /// An engine event of the standard-security, RDSTLS and activation paths.
    Extension(Box<RdpExtensionEvent>),
    /// An event built elsewhere (the TLS handshake), published in order.
    Ready(Box<Event>),
}

// ---------------------------------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------------------------------

/// The TLS persona, certificate and certificate public keys of an instance.
pub struct RdpTls {
    /// Handshake behaviour.
    pub persona: Arc<TlsPersona>,
    /// Certificate chain and key.
    pub identity: Arc<ServerIdentity>,
    /// `SubjectPublicKey` bits of each key of each identity entry.
    keys: Vec<EntryKeys>,
    /// Resumable TLS sessions of the listener.
    sessions: Arc<SessionCache>,
    /// `tls-server-end-point` bindings of the certificates, for CredSSP's NTLM.
    bindings: Arc<TlsChannelBindings>,
}

/// The names of an identity entry and the public key of each of its keys.
type EntryKeys = (Vec<String>, Vec<(KeyKind, Vec<u8>)>);

impl std::fmt::Debug for RdpTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RdpTls")
            .field("persona", &self.persona.name)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyKind {
    Rsa,
    Ecdsa,
}

/// Whether `name` matches an identity entry name (exact or `*.` wildcard, ASCII
/// case-insensitive), as the TLS layer picks entries.
fn name_matches(pattern: &str, name: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return name
            .split_once('.')
            .is_some_and(|(_, rest)| rest.eq_ignore_ascii_case(suffix));
    }
    pattern.eq_ignore_ascii_case(name)
}

impl RdpTls {
    /// The TLS of an instance; fails when a key cannot give its public key.
    pub fn new(persona: Arc<TlsPersona>, identity: Arc<ServerIdentity>) -> Result<Self, String> {
        let mut keys = Vec::new();
        for e in &identity.entries {
            let mut ks = Vec::new();
            for k in &e.keys {
                let kind = match k.key {
                    PrivateKey::Rsa(_) => KeyKind::Rsa,
                    _ => KeyKind::Ecdsa,
                };
                let bits = k
                    .key
                    .public_key_bits()
                    .map_err(|e| format!("certificate key: {e}"))?;
                ks.push((kind, bits));
            }
            keys.push((e.names.clone(), ks));
        }
        let bindings = Arc::new(TlsChannelBindings::new(&identity).assume_tls());
        Ok(Self {
            persona,
            identity,
            keys,
            sessions: Arc::new(SessionCache::new(DEFAULT_SESSION_CACHE)),
            bindings,
        })
    }

    /// The channel bindings of the certificates (CredSSP always runs inside this TLS).
    pub fn channel_bindings(&self) -> Arc<TlsChannelBindings> {
        self.bindings.clone()
    }

    /// The public key of the certificate presented for `sni` with `signature_scheme`: the
    /// CredSSP public-key binding covers it.
    fn public_key(&self, sni: Option<&str>, signature_scheme: Option<String>) -> Option<Vec<u8>> {
        let entry = sni
            .and_then(|s| {
                self.keys
                    .iter()
                    .find(|(names, _)| names.iter().any(|n| name_matches(n, s)))
            })
            .or_else(|| self.keys.get(self.identity.default_entry))?;
        let keys = &entry.1;
        if keys.len() == 1 {
            return keys.first().map(|(_, b)| b.clone());
        }
        let wanted = match signature_scheme.map(|s| s.to_ascii_lowercase()) {
            Some(s) if s.contains("ecdsa") => KeyKind::Ecdsa,
            _ => KeyKind::Rsa,
        };
        keys.iter()
            .find(|(k, _)| *k == wanted)
            .or_else(|| keys.first())
            .map(|(_, b)| b.clone())
    }
}

/// The in-band TLS upgrade of one session: recorded, captured, reported.
pub struct CaptureUpgrader {
    tls: Arc<RdpTls>,
    ctx: SessionCtx,
    bridge: Arc<Bridge<Work>>,
    public_key: Arc<Mutex<Option<Vec<u8>>>>,
}

impl CaptureUpgrader {
    /// The upgrader of one session; the presented public key is written to `public_key`.
    pub fn new(
        tls: Arc<RdpTls>,
        ctx: SessionCtx,
        bridge: Arc<Bridge<Work>>,
        public_key: Arc<Mutex<Option<Vec<u8>>>>,
    ) -> Self {
        Self {
            tls,
            ctx,
            bridge,
            public_key,
        }
    }

    async fn run(
        &self,
        io: BoxedIo,
        conn: &ConnInfo,
    ) -> Result<(BoxedIo, TlsSummary), UpgradeError> {
        let ctx = &self.ctx;
        let capture = HandshakeCapture::reporting(ctx.emitter.clone(), None);
        let upgrader = rsh_tls::PersonaUpgrader::new(
            self.tls.persona.clone(),
            self.tls.identity.clone(),
            ctx.env.clone(),
        )
        .with_session_cache(self.tls.sessions.clone())
        .with_observer(capture.clone());
        let recording = ctx.recording_upgrader(Arc::new(upgrader));
        let result = tokio::select! {
            r = recording.upgrade(io, conn) => r,
            () = ctx.cancel.cancelled() => Err(UpgradeError("cancelled".into())),
        };
        if let Some(captured) = capture.take() {
            let raw = match &captured {
                Captured::Completed(info) => {
                    *self.public_key.lock() = self.tls.public_key(
                        info.sni.as_deref(),
                        info.signature_scheme.map(|s| format!("{s:?}")),
                    );
                    Some(info.client_hello_raw.clone())
                }
                Captured::Failed {
                    client_hello_raw, ..
                } => client_hello_raw.clone(),
            };
            let reference = match raw {
                Some(raw) => {
                    store_object(
                        ctx,
                        BodyRole::Other,
                        "tls-client-hello",
                        "application/octet-stream",
                        &raw,
                    )
                    .await
                }
                None => None,
            };
            let event = boxed::event(&ctx.emitter, tls_payload(&captured, reference));
            self.bridge.push(Work::Ready(event));
        }
        match result {
            Ok((io, summary)) => {
                Metrics::inc(&ctx.metrics.tls_handshakes);
                ctx.emitter.set_tls(summary.clone());
                Ok((io, summary))
            }
            Err(e) => {
                Metrics::inc(&ctx.metrics.tls_failures);
                tracing::debug!(error = %e, "RDP TLS handshake failed");
                Err(e)
            }
        }
    }
}

impl TlsUpgrader for CaptureUpgrader {
    fn upgrade<'a>(
        &'a self,
        io: BoxedIo,
        conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        Box::pin(self.run(io, conn))
    }
}

// ---------------------------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------------------------

/// The engine handler of one session.
pub struct SessionHandler {
    /// Queue to the telemetry task.
    pub bridge: Arc<Bridge<Work>>,
    /// In-band TLS, when the persona may select it.
    pub tls: Option<Arc<dyn TlsUpgrader>>,
    /// CredSSP token exchanges, when the persona may select CredSSP.
    pub ntlm: Option<Arc<dyn TokenExchangeFactory>>,
    /// Honey accounts.
    pub auth: Arc<HoneyAuth>,
    /// Public key of the certificate presented on this connection.
    pub public_key: Arc<Mutex<Option<Vec<u8>>>>,
}

impl RdpHandler for SessionHandler {
    fn on_event(&self, _conn: &ConnInfo, event: RdpEvent) {
        self.bridge.push(Work::Rdp(Box::new(event)));
    }

    fn on_extension_event(&self, _conn: &ConnInfo, event: RdpExtensionEvent) {
        self.bridge.push(Work::Extension(Box::new(event)));
    }

    fn tls_upgrader(&self) -> Option<Arc<dyn TlsUpgrader>> {
        self.tls.clone()
    }

    fn token_exchange(&self) -> Option<Arc<dyn TokenExchangeFactory>> {
        self.ntlm.clone()
    }

    fn auth_policy(&self) -> Arc<dyn AuthPolicy> {
        self.auth.clone() as Arc<dyn AuthPolicy>
    }

    fn server_public_key(&self, _conn: &ConnInfo) -> Option<Vec<u8>> {
        self.public_key.lock().clone()
    }
}

// ---------------------------------------------------------------------------------------------
// Actors that authenticated (twin hand-over)
// ---------------------------------------------------------------------------------------------

/// Actors that authenticated with a honey account, oldest forgotten first.
#[derive(Debug)]
pub struct Authenticated {
    cap: usize,
    inner: Mutex<(HashSet<String>, VecDeque<String>)>,
}

impl Authenticated {
    /// A memory of at most `cap` actors.
    pub fn new(cap: usize) -> Self {
        Self {
            cap,
            inner: Mutex::new((HashSet::new(), VecDeque::new())),
        }
    }

    /// Remembers `actor`.
    pub fn insert(&self, actor: &str) {
        if self.cap == 0 {
            return;
        }
        let mut g = self.inner.lock();
        let (set, order) = &mut *g;
        if set.contains(actor) {
            return;
        }
        while set.len() >= self.cap {
            match order.pop_front() {
                Some(old) => {
                    set.remove(&old);
                }
                None => break,
            }
        }
        set.insert(actor.to_owned());
        order.push_back(actor.to_owned());
    }

    /// Whether `actor` authenticated before.
    pub fn contains(&self, actor: &str) -> bool {
        self.inner.lock().0.contains(actor)
    }
}

// ---------------------------------------------------------------------------------------------
// Telemetry
// ---------------------------------------------------------------------------------------------

/// Names of the security protocols in a `requestedProtocols` mask (`rdp` for none).
pub fn protocol_names(bits: u32) -> Vec<String> {
    if bits == 0 {
        return vec!["rdp".into()];
    }
    let mut out: Vec<String> = SecurityProtocol::ALL
        .iter()
        .filter(|p| bits & p.bit() != 0)
        .map(label)
        .collect();
    let known = SecurityProtocol::ALL.iter().fold(0u32, |a, p| a | p.bit());
    if bits & !known != 0 {
        out.push(format!("0x{:08X}", bits & !known));
    }
    out
}

/// The task publishing one session's events.
pub struct Telemetry {
    ctx: SessionCtx,
    auth: Arc<HoneyAuth>,
    actor: String,
    remember: Option<Arc<Authenticated>>,
    budget: Budget,
}

impl std::fmt::Debug for Telemetry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Telemetry")
            .field("session", &self.ctx.conn.session_id)
            .finish_non_exhaustive()
    }
}

impl Telemetry {
    /// The task of one session; actors that authenticate go to `remember`.
    pub fn new(
        ctx: SessionCtx,
        auth: Arc<HoneyAuth>,
        actor: String,
        remember: Option<Arc<Authenticated>>,
        max_events: u64,
    ) -> Self {
        Self {
            ctx,
            auth,
            actor,
            remember,
            budget: Budget::new(max_events, BUDGET),
        }
    }

    /// Publishes everything queued until the bridge closes.
    pub async fn run(mut self, mut rx: mpsc::Receiver<Work>) -> Self {
        while let Some(w) = rx.recv().await {
            match w {
                Work::Rdp(e) => self.rdp(*e).await,
                Work::Extension(e) => self.extension(*e).await,
                Work::Ready(e) => self.emit(e).await,
            }
        }
        self
    }

    async fn emit(&mut self, event: Box<Event>) {
        let ctx = self.ctx.clone();
        self.budget.emit(&ctx, event).await;
    }

    async fn emit_rdp(&mut self, d: RdpDetail) {
        let e = boxed::event(&self.ctx.emitter, Payload::Rdp(d));
        self.emit(e).await;
    }

    fn detail(phase: &str) -> RdpDetail {
        let mut d = RdpDetail::default();
        d.extra.insert("phase".into(), json!(phase));
        d
    }

    async fn rdp(&mut self, event: RdpEvent) {
        if !matches!(event, RdpEvent::Anomaly { .. }) {
            count_request(&self.ctx);
        }
        match event {
            RdpEvent::ConnectionRequest { raw, request } => {
                let object = store_object(
                    &self.ctx,
                    BodyRole::Other,
                    "rdp-connection-request",
                    "application/octet-stream",
                    &raw,
                )
                .await;
                let mut d = Self::detail("connection_request");
                d.cookie = request.cookie.as_deref().map(capped_str);
                if let Some(n) = &request.negotiation {
                    d.requested_protocols = Some(protocol_names(n.requested_protocols));
                    d.extra.insert("negotiation_flags".into(), json!(n.flags));
                }
                if let Some(t) = &request.routing_token {
                    d.extra
                        .insert("routing_token_hex".into(), json!(hex_capped(t, EXCERPT)));
                }
                if let Some(c) = &request.correlation {
                    d.extra.insert("correlation".into(), json!(c));
                }
                if !request.oddities.is_empty() {
                    d.extra.insert(
                        "oddities".into(),
                        json!(
                            request
                                .oddities
                                .iter()
                                .take(16)
                                .map(|o| capped_str(o))
                                .collect::<Vec<_>>()
                        ),
                    );
                }
                d.extra
                    .insert("request_hex".into(), json!(hex_capped(&raw, EXCERPT)));
                if let Some(o) = object {
                    d.extra.insert("request_object".into(), json!(o));
                }
                self.emit_rdp(d).await;
            }
            RdpEvent::Negotiation {
                requested_protocols,
                result,
            } => {
                let mut d = Self::detail("negotiation");
                d.requested_protocols = requested_protocols.map(protocol_names);
                match &result {
                    rsh_proto_rdp::NegotiationResult::Selected { protocol, flags } => {
                        d.selected_protocol = Some(label(protocol));
                        d.extra.insert("response_flags".into(), json!(flags));
                    }
                    rsh_proto_rdp::NegotiationResult::Failed { code } => {
                        d.failure_code = Some(format!("0x{code:08X}"));
                    }
                    rsh_proto_rdp::NegotiationResult::Refused => {
                        d.extra.insert("refused".into(), json!(true));
                    }
                }
                self.emit_rdp(d).await;
            }
            RdpEvent::TlsEstablished { .. } | RdpEvent::TlsFailed { .. } => {
                // The TLS event comes from the upgrader, with the ClientHello.
            }
            RdpEvent::CredsspStart {
                client_version,
                mechanism,
                token,
                raw,
            } => {
                let mut d = Self::detail("credssp");
                d.credssp_stage = Some("start".into());
                d.client_version = Some(client_version.to_string());
                d.extra.insert("mechanism".into(), json!(label(&mechanism)));
                d.extra
                    .insert("token_hex".into(), json!(hex_capped(&token, EXCERPT)));
                d.extra
                    .insert("message_hex".into(), json!(hex_capped(&raw, EXCERPT)));
                self.emit_rdp(d).await;
            }
            RdpEvent::PublicKeyBinding {
                scheme,
                effective_version,
                verified,
            } => {
                let mut d = Self::detail("credssp");
                d.credssp_stage = Some("public_key_binding".into());
                d.extra.insert("scheme".into(), json!(label(&scheme)));
                d.extra
                    .insert("effective_version".into(), json!(effective_version));
                d.extra.insert("verified".into(), json!(verified));
                self.emit_rdp(d).await;
            }
            RdpEvent::EarlyUserAuthorization { result } => {
                let mut d = Self::detail("credssp");
                d.credssp_stage = Some("early_user_authorization".into());
                d.extra.insert("result".into(), json!(result));
                self.emit_rdp(d).await;
            }
            RdpEvent::ClientData { h221_key, data, .. } => {
                let mut d = Self::detail("client_data");
                if let Some(core) = &data.core {
                    d.client_name = Some(capped_str(&core.client_name));
                    d.client_build = Some(core.client_build);
                    d.client_version = Some(format!("0x{:08X}", core.version));
                    d.keyboard_layout = Some(core.keyboard_layout);
                    d.client_dig_product_id = core.client_dig_product_id.as_deref().map(capped_str);
                    d.desktop_width = Some(core.desktop_width);
                    d.desktop_height = Some(core.desktop_height);
                    d.extra
                        .insert("color_depth".into(), json!(core.color_depth));
                    d.extra
                        .insert("keyboard_type".into(), json!(core.keyboard_type));
                    d.extra.insert(
                        "early_capability_flags".into(),
                        json!(core.early_capability_flags),
                    );
                }
                d.extra
                    .insert("h221_key".into(), json!(capped_str(&h221_key)));
                d.extra.insert(
                    "block_order".into(),
                    json!(data.block_order.iter().take(32).collect::<Vec<_>>()),
                );
                if !data.oddities.is_empty() {
                    d.extra.insert(
                        "oddities".into(),
                        json!(
                            data.oddities
                                .iter()
                                .take(16)
                                .map(|o| capped_str(o))
                                .collect::<Vec<_>>()
                        ),
                    );
                }
                self.emit_rdp(d).await;
            }
            RdpEvent::ClientInfo { info } => {
                let mut d = Self::detail("client_info");
                d.extra
                    .insert("user_name".into(), json!(capped_str(&info.user_name)));
                d.extra
                    .insert("domain".into(), json!(capped_str(&info.domain)));
                d.extra.insert(
                    "alternate_shell".into(),
                    json!(capped_str(&info.alternate_shell)),
                );
                d.extra
                    .insert("working_dir".into(), json!(capped_str(&info.working_dir)));
                d.extra
                    .insert("password_present".into(), json!(info.password_present));
                self.emit_rdp(d).await;
            }
            RdpEvent::Credential {
                source,
                credential,
                decision,
            } => {
                let mut extra = Map::new();
                extra.insert("source".into(), json!(label(&source)));
                if matches!(decision, Some(rsh_base::AuthDecision::Accept { .. }))
                    && let Some(r) = &self.remember
                {
                    r.insert(&self.actor);
                }
                let e = boxed(|| {
                    credential_event(
                        &self.ctx,
                        &self.auth,
                        SERVICE,
                        &credential,
                        decision.as_ref(),
                        extra,
                    )
                });
                self.emit(e).await;
            }
            RdpEvent::Anomaly {
                stage,
                kind,
                detail,
                excerpt,
            } => {
                let mut extra = Map::new();
                extra.insert("stage".into(), json!(label(&stage)));
                let shown = shown_excerpt(stage, &excerpt);
                let e = boxed(|| anomaly_event(&self.ctx, SERVICE, &kind, &detail, shown, extra));
                self.emit(e).await;
            }
            RdpEvent::Disconnect { stage, reason } => {
                let mut d = Self::detail("disconnect");
                d.extra.insert("stage".into(), json!(label(&stage)));
                d.extra.insert("reason".into(), json!(label(&reason)));
                self.emit_rdp(d).await;
            }
        }
    }

    async fn extension(&mut self, event: RdpExtensionEvent) {
        count_request(&self.ctx);
        let stage = |phase: &str, stage: &str| {
            let mut d = Self::detail(phase);
            d.extra.insert("stage".into(), json!(stage));
            d
        };
        let d = match event {
            RdpExtensionEvent::AutoReconnectCookieIssued { logon_id } => {
                let mut d = stage("auto_reconnect", "cookie_issued");
                d.extra.insert("logon_id".into(), json!(logon_id));
                d
            }
            RdpExtensionEvent::AutoReconnectChecked {
                logon_id,
                outcome,
                principal,
            } => {
                let mut d = stage("auto_reconnect", "checked");
                d.extra.insert("logon_id".into(), json!(logon_id));
                d.extra.insert("outcome".into(), json!(outcome));
                d.extra.insert(
                    "principal".into(),
                    json!(principal.as_deref().map(capped_str)),
                );
                d
            }
            RdpExtensionEvent::StandardSecuritySelected {
                client_methods,
                client_ext_methods,
                encryption_method,
                encryption_level,
                server_random,
            } => {
                let mut d = stage("standard_security", "selected");
                d.extra
                    .insert("client_methods".into(), json!(client_methods));
                d.extra
                    .insert("client_ext_methods".into(), json!(client_ext_methods));
                d.extra
                    .insert("encryption_method".into(), json!(encryption_method));
                d.extra
                    .insert("encryption_level".into(), json!(encryption_level));
                d.extra.insert(
                    "server_random_hex".into(),
                    json!(hex_capped(&server_random, EXCERPT)),
                );
                d
            }
            RdpExtensionEvent::SecurityExchange {
                flags,
                exchange,
                client_random,
            } => {
                let mut d = stage("standard_security", "security_exchange");
                d.extra.insert("flags".into(), json!(flags));
                d.extra
                    .insert("exchange".into(), bounded_json(&exchange, MAX_VALUE_JSON));
                d.extra.insert(
                    "client_random_hex".into(),
                    json!(hex_capped(&client_random, EXCERPT)),
                );
                d
            }
            RdpExtensionEvent::MacMismatch { flags, length } => {
                let mut extra = Map::new();
                extra.insert("flags".into(), json!(flags));
                extra.insert("length".into(), json!(length));
                let e = boxed(|| {
                    anomaly_event(
                        &self.ctx,
                        SERVICE,
                        "mac_mismatch",
                        "a protected client PDU whose MAC did not verify",
                        None,
                        extra,
                    )
                });
                self.emit(e).await;
                return;
            }
            RdpExtensionEvent::RdstlsCapabilities {
                version,
                supported_versions,
            } => {
                let mut d = stage("rdstls", "capabilities");
                d.extra.insert("version".into(), json!(version));
                d.extra
                    .insert("supported_versions".into(), json!(supported_versions));
                d
            }
            RdpExtensionEvent::RdstlsAuthRequest { request } => {
                let mut d = stage("rdstls", "auth_request");
                d.extra
                    .insert("request".into(), bounded_json(&request, MAX_VALUE_JSON));
                d
            }
            RdpExtensionEvent::RdstlsAuthResponse { result_code } => {
                let mut d = stage("rdstls", "auth_response");
                d.extra.insert("result_code".into(), json!(result_code));
                d
            }
            RdpExtensionEvent::DemandActiveSent {
                share_id,
                capability_sets,
            } => {
                let mut d = stage("activation", "demand_active");
                d.extra.insert("share_id".into(), json!(share_id));
                d.extra
                    .insert("capability_sets".into(), json!(capability_sets));
                d
            }
            RdpExtensionEvent::ConfirmActive { confirm } => {
                // The client's capability sets: fingerprint material.
                let mut d = stage("activation", "confirm_active");
                d.extra
                    .insert("confirm".into(), bounded_json(&confirm, MAX_VALUE_JSON));
                d
            }
            RdpExtensionEvent::ActivationPdu { pdu } => {
                let mut d = stage("activation", "client_pdu");
                d.extra
                    .insert("pdu".into(), bounded_json(&pdu, MAX_VALUE_JSON));
                d
            }
            RdpExtensionEvent::FastPathPdu { header, length } => {
                let mut d = stage("activation", "fast_path_pdu");
                d.extra.insert("header".into(), json!(header));
                d.extra.insert("length".into(), json!(length));
                d
            }
            RdpExtensionEvent::ActivationComplete { client_pdus } => {
                let mut d = stage("activation", "complete");
                d.extra.insert("client_pdus".into(), json!(client_pdus));
                d
            }
        };
        self.emit_rdp(d).await;
    }

    /// The session summary event and recording note.
    pub async fn summary(&mut self, s: &RdpSummary) {
        let body = json!({
            "stage": label(&s.stage),
            "disconnect": label(&s.disconnect),
            "cookie": s.cookie.as_deref().map(capped_str),
            "requested_protocols": s.requested_protocols.map(protocol_names),
            "negotiation": s.negotiation,
            "credssp_client_version": s.credssp_client_version,
            "credentials_captured": s.credentials_captured,
            "authenticated_principal": s.authenticated_principal.as_deref().map(capped_str),
            "client_name": s.client_name.as_deref().map(capped_str),
            "client_build": s.client_build,
            "anomalies": s.anomalies,
            "duration_ms": s.duration_ms,
        });
        let _ = self.ctx.recorder.note("rdp_summary", None, &body);
        let mut d = Self::detail("session_summary");
        if let Value::Object(m) = body {
            for (k, v) in m {
                d.extra.insert(k, v);
            }
        }
        d.extra.insert("phase".into(), json!("session_summary"));
        self.emit_rdp(d).await;
    }
}

/// The bytes an anomaly of `stage` may show. In the MCS domain and RDSTLS stages the bytes at
/// fault can be the Client Info PDU or the redirection credentials, password included.
fn shown_excerpt(stage: Stage, excerpt: &[u8]) -> Option<&[u8]> {
    (!matches!(stage, Stage::McsDomain | Stage::Rdstls)).then_some(excerpt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_masks_are_named() {
        assert_eq!(protocol_names(0), ["rdp"]);
        assert_eq!(protocol_names(0x0B), ["ssl", "hybrid", "hybrid_ex"]);
        assert_eq!(protocol_names(0x0100_0001), ["ssl", "0x01000000"]);
    }

    #[test]
    fn wildcard_names_match_one_label() {
        assert!(name_matches("*.retail.example", "fs.retail.example"));
        assert!(!name_matches("*.retail.example", "a.b.retail.example"));
        assert!(name_matches("FS.retail.example", "fs.RETAIL.example"));
    }

    #[test]
    fn remembered_actors_are_bounded() {
        let a = Authenticated::new(2);
        a.insert("a");
        a.insert("b");
        a.insert("a");
        a.insert("c");
        assert!(!a.contains("a") && a.contains("b") && a.contains("c"));
        let none = Authenticated::new(0);
        none.insert("x");
        assert!(!none.contains("x"));
    }

    #[test]
    fn no_excerpt_where_a_password_is_read() {
        let bytes = b"p\0a\0s\0s\0";
        assert_eq!(shown_excerpt(Stage::McsDomain, bytes), None);
        assert_eq!(shown_excerpt(Stage::Rdstls, bytes), None);
        assert_eq!(
            shown_excerpt(Stage::McsConnect, bytes),
            Some(bytes.as_slice())
        );
    }
}
