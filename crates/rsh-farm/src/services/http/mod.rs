//! HTTP and HTTPS, backed by the profile runtime.
//!
//! One [`HttpInstance`] per surface of a decoy version:
//!
//! * clear (`http`) or TLS (`https`, or any surface with a `tls` block): the TLS persona and
//!   the decoy's certificate come from the catalogue, the handshake goes through the
//!   recorder (cleartext recorded as a child stream) and is reported as a TLS event with the
//!   ClientHello stored as an artifact and its JA3/JA4;
//! * ALPN `h2` selects rsh-http2 with the profile's HTTP/2 persona, anything else rsh-http;
//! * every request becomes a lossless [`rsh_profile::HttpRequestView`]
//!   ([`view`]); a request with a body is checked on its head
//!   ([`rsh_profile::Runtime::check_head`], early answers) and answered once complete
//!   ([`rsh_profile::Runtime::respond_after_head`]), any other with
//!   [`rsh_profile::Runtime::respond`]; the answer is written back with nothing lost
//!   ([`plan`]): exact bytes, delay and split timing, connection fate;
//! * the runtime is given the profile's NTLM factory (`ntlm_by_profile`) for its
//!   `token_exchange` extractors, and forgets the connection's exchanges when it ends
//!   ([`rsh_profile::Runtime::end_session`]);
//! * misses are answered degraded or handed to a twin ([`session`], [`relay`]).

pub mod plan;
mod publish;
pub mod relay;
pub mod session;
pub mod verdict;
pub mod view;

mod h1;
mod h2;
mod held;

use std::sync::Arc;

use rsh_base::{BoxFuture, BoxedIo, TlsUpgrader, Transport};
use rsh_http::ConnPolicy;
use rsh_http2::H2Persona;
use rsh_profile::spec::FieldSourceSpec;
use rsh_profile::{Bundle, DecoyConfig, Runtime, RuntimeDeps, StateTtls};
use rsh_tls::{PersonaUpgrader, ServerIdentity, TlsPersona};
use serde_json::Value;

use crate::catalog::DocRef;
use crate::config::HttpSection;
use crate::metrics::Metrics;
use crate::services::{DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd};
use crate::shared::auth::HoneyAuth;
use crate::shared::redact::PasswordField;
use crate::shared::tls::{Captured, HandshakeCapture, tls_payload};
use crate::twin::{DecoyTwin, TwinManager};

/// Engine name in events and metrics.
pub const ENGINE: &str = "http";

/// The HTTP/HTTPS service.
#[derive(Debug, Default, Clone, Copy)]
pub struct HttpService;

impl Service for HttpService {
    fn name(&self) -> &'static str {
        ENGINE
    }

    fn protocols(&self) -> &'static [&'static str] {
        &["http", "https"]
    }

    fn transports(&self) -> &'static [Transport] {
        &[Transport::Tcp]
    }

    fn build(&self, ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        HttpInstance::build(ctx).map(|i| Arc::new(i) as Arc<dyn ServiceInstance>)
    }
}

/// TLS settings of a surface.
pub struct TlsSetup {
    /// Handshake behaviour.
    pub persona: Arc<TlsPersona>,
    /// Certificate chain and keys.
    pub identity: Arc<ServerIdentity>,
}

/// One built HTTP surface.
pub struct HttpInstance {
    pub(crate) profile: String,
    /// The bundle's id, as the runtime names it to the honeytoken source.
    pub(crate) bundle_id: String,
    pub(crate) runtime: Arc<Runtime>,
    pub(crate) policy: Arc<ConnPolicy>,
    pub(crate) tls: Option<TlsSetup>,
    pub(crate) h2: Option<Arc<H2Persona>>,
    pub(crate) ntlm: Option<Arc<dyn rsh_base::TokenExchangeFactory>>,
    /// The profile declares `token_exchange` extractors: the runtime steps NTLM/Negotiate
    /// itself (with `ntlm`), and the session's own stepping is off.
    pub(crate) runtime_exchange: bool,
    pub(crate) auth: Arc<HoneyAuth>,
    pub(crate) twin: Option<Arc<DecoyTwin>>,
    pub(crate) twins: Option<Arc<TwinManager>>,
    pub(crate) http: HttpSection,
    pub(crate) metrics: Arc<Metrics>,
    pub(crate) honeytokens: Arc<crate::shared::honeytokens::NodeHoneytokens>,
    /// Where the profile reads a password, besides the authorization.
    pub(crate) password_fields: Vec<PasswordField>,
    /// Where the profile reads a login, for the requests it is never shown.
    pub(crate) login_fields: Vec<session::LoginField>,
    /// Profile mechanisms that take the session's NTLM/Negotiate verdict.
    pub(crate) verdicts: verdict::VerdictMechanisms,
    /// Warnings found while building (reported by `--check`).
    pub warnings: Vec<String>,
}

impl std::fmt::Debug for HttpInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpInstance")
            .field("profile", &self.profile)
            .field("tls", &self.tls.is_some())
            .field("h2", &self.h2.is_some())
            .field("ntlm", &self.ntlm.is_some())
            .field("twin", &self.twin.is_some())
            .finish_non_exhaustive()
    }
}

/// The connection policy for a bundle: `connection_policy.http1` when it is an rsh-http
/// policy, else the whole `connection_policy` when it is one, else the node default, else
/// rsh-http's default (with a warning).
pub fn conn_policy(
    bundle_policy: &Value,
    http: &HttpSection,
    warnings: &mut Vec<String>,
) -> Result<Arc<ConnPolicy>, String> {
    let parsed = bundle_policy
        .get("http1")
        .and_then(|v| serde_json::from_value::<ConnPolicy>(v.clone()).ok())
        .or_else(|| serde_json::from_value::<ConnPolicy>(bundle_policy.clone()).ok());
    let policy = match parsed {
        Some(p) => p,
        None => match &http.default_conn_policy {
            Some(p) => p.clone(),
            None => {
                warnings.push(
                    "bundle has no rsh-http connection policy; rsh-http defaults apply".into(),
                );
                ConnPolicy::default()
            }
        },
    };
    policy
        .validate()
        .map_err(|e| format!("connection policy: {e}"))?;
    Ok(Arc::new(policy))
}

fn h2_persona_name(bundle: &Bundle, ctx: &DecoyContext<'_>) -> Option<String> {
    let profile = &ctx.binding.profile;
    bundle
        .connection_policy()
        .get("http2")
        .and_then(|v| v.get("persona"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            let by = &ctx.catalog.config().h2_by_profile;
            by.get(&profile.to_string())
                .or_else(|| by.get(profile.name()))
                .cloned()
        })
}

/// Why the measurement of a profile does not speak for the TLS persona a surface serves; `None`
/// when it does, or when the profile was never measured (its gate says that already).
fn tls_not_measured(
    measured: Option<&rsh_profile::spec::GateMeasurement>,
    name: &str,
    served: &str,
) -> Option<String> {
    match measured?.tls_personas.iter().find(|p| p.name == name) {
        Some(p) if p.sha256.eq_ignore_ascii_case(served) => None,
        Some(_) => Some(format!(
            "TLS persona {name} is not the document its fidelity gate was measured with"
        )),
        None => Some(format!(
            "its fidelity gate was not measured with the TLS persona {name}"
        )),
    }
}

impl HttpInstance {
    /// Builds the instance for one surface.
    pub fn build(ctx: &DecoyContext<'_>) -> Result<Self, String> {
        let shared = ctx.shared;
        let profile = &ctx.binding.profile;
        let mut warnings = Vec::new();
        let bundle = ctx.catalog.bundle(profile).map_err(|e| e.to_string())?;
        let auth = Arc::new(ctx.auth.clone());
        let ntlm = {
            let by = &ctx.catalog.config().ntlm_by_profile;
            match by
                .get(&profile.to_string())
                .or_else(|| by.get(profile.name()))
            {
                Some(name) => {
                    let persona = ctx.catalog.ntlm_persona(name).map_err(|e| e.to_string())?;
                    let factory = rsh_proto_ntlm::NtlmFactory::new(
                        persona,
                        auth.clone() as Arc<dyn rsh_base::AuthPolicy>,
                        shared.env.clone(),
                    )
                    .map_err(|e| format!("NTLM persona {name}: {e}"))?;
                    Some(Arc::new(factory) as Arc<dyn rsh_base::TokenExchangeFactory>)
                }
                None => None,
            }
        };
        let runtime_exchange = bundle.spec().credentials.iter().any(|c| {
            matches!(
                c.scheme,
                Some(rsh_profile::spec::AuthSchemeSpec::TokenExchange(_))
            )
        });
        if runtime_exchange && ntlm.is_none() {
            warnings.push(format!(
                "profile {profile} declares token_exchange extractors but has no NTLM persona \
                 (ntlm_by_profile): they extract nothing"
            ));
        }
        // The runtime runs the exchange itself for `token_exchange` extractors: no verdict
        // is then handed to it, which would take the place of its own.
        let verdicts = if runtime_exchange {
            verdict::VerdictMechanisms::default()
        } else {
            verdict::VerdictMechanisms::new(&shared.http.ntlm_verdict_mechanisms)
        };
        let configured = shared.http.ntlm_verdict_mechanisms.len();
        if runtime_exchange && configured > 0 {
            warnings.push(format!(
                "profile {profile} declares token_exchange extractors: \
                 http.ntlm_verdict_mechanisms is ignored for it"
            ));
        } else if configured > rsh_profile::MAX_EXTERNAL_VERDICTS {
            warnings.push(format!(
                "http.ntlm_verdict_mechanisms names more than {} mechanisms: the rest get no \
                 verdict",
                rsh_profile::MAX_EXTERNAL_VERDICTS
            ));
        }
        let password_fields = bundle
            .spec()
            .credentials
            .iter()
            .filter_map(|c| match c.password.as_ref()? {
                FieldSourceSpec::Header(name) => Some(PasswordField::Header(name.clone())),
                FieldSourceSpec::Query(name) => Some(PasswordField::Query(name.clone())),
                FieldSourceSpec::Cookie(name) => Some(PasswordField::Cookie(name.clone())),
                _ => None,
            })
            .collect();
        let login_fields = bundle
            .spec()
            .credentials
            .iter()
            .filter_map(|c| {
                Some(session::LoginField {
                    mechanism: c.mechanism.clone(),
                    username: c.username.clone(),
                    password: c.password.clone()?,
                    domain: c.domain.clone(),
                    split_domain: c.split_domain,
                })
            })
            .collect();
        for c in &bundle.spec().credentials {
            if let Some(rsh_profile::spec::AuthSchemeSpec::External(e)) = &c.scheme {
                let m = e.mechanism.as_deref().unwrap_or(&c.mechanism);
                if ntlm.is_none() || !verdicts.contains(m) {
                    warnings.push(format!(
                        "profile {profile}: extractor {} waits for a {m} verdict, which needs \
                         an NTLM persona (ntlm_by_profile) and the mechanism in \
                         http.ntlm_verdict_mechanisms: it extracts nothing",
                        c.id
                    ));
                }
            }
        }
        let mut deps = RuntimeDeps::new(shared.env.clone(), shared.state.clone())
            .with_auth(auth.clone() as Arc<dyn rsh_base::AuthPolicy>)
            .with_honeytokens(shared.honeytokens.clone());
        if let Some(f) = &ntlm {
            deps = deps.with_token_exchange(f.clone());
        }
        if shared.http.handlers
            && let Some(h) = &shared.handlers
        {
            deps = deps.with_handlers(h.clone());
        }
        let runtime = Runtime::new(
            bundle.clone(),
            DecoyConfig {
                decoy_id: ctx.decoy.id.to_string(),
                facts: profile_facts(ctx.facts, &ctx.decoy.addresses),
                enabled_packs: ctx.binding.vuln_packs.clone(),
                state_ttls: StateTtls::default(),
            },
            deps,
        )
        .map_err(|e| format!("profile {profile}: {e}"))?;
        let policy = conn_policy(bundle.connection_policy(), &shared.http, &mut warnings)?;

        let tls = match &ctx.surface.tls {
            Some(t) => {
                let persona = ctx
                    .catalog
                    .tls_persona(&t.tls_persona)
                    .map_err(|e| e.to_string())?;
                let served = ctx
                    .catalog
                    .document_digest(&DocRef::TlsPersona(t.tls_persona.clone()));
                let measured = bundle.spec().fidelity_gate.measured.as_ref();
                if let Some(why) = tls_not_measured(measured, &t.tls_persona, &served) {
                    if ctx.catalog.requires_gate() {
                        return Err(format!("profile {profile}: {why}"));
                    }
                    warnings.push(format!("profile {profile}: {why}"));
                }
                let identity = ctx
                    .catalog
                    .identity(&ctx.decoy.id, &ctx.persona.persona, &t.certificate)
                    .map_err(|e| e.to_string())?;
                Some(TlsSetup { persona, identity })
            }
            None if ctx.surface.protocol.eq_ignore_ascii_case("https") => {
                return Err(format!(
                    "https surface on port {} has no tls block",
                    ctx.surface.port
                ));
            }
            None => None,
        };
        let h2 = match h2_persona_name(&bundle, ctx) {
            Some(name) => Some(ctx.catalog.h2_persona(&name).map_err(|e| e.to_string())?),
            None => None,
        };
        if let Some(t) = &tls
            && t.persona.alpn.protocols.iter().any(|p| p == "h2")
            && h2.is_none()
        {
            return Err(format!(
                "TLS persona offers h2 but profile {profile} has no HTTP/2 persona"
            ));
        }
        Ok(Self {
            profile: profile.to_string(),
            bundle_id: bundle.id().to_owned(),
            honeytokens: shared.honeytokens.clone(),
            runtime: Arc::new(runtime),
            policy,
            tls,
            h2,
            ntlm,
            runtime_exchange,
            auth,
            password_fields,
            login_fields,
            verdicts,
            twin: ctx.twin.clone(),
            twins: shared.twins.clone(),
            http: shared.http.clone(),
            metrics: shared.metrics.clone(),
            warnings,
        })
    }

    async fn handshake(
        &self,
        tls: &TlsSetup,
        io: BoxedIo,
        ctx: &SessionCtx,
        session: &session::HttpSession,
    ) -> Result<(BoxedIo, Option<String>), SessionEnd> {
        let capture = HandshakeCapture::new();
        let upgrader =
            PersonaUpgrader::new(tls.persona.clone(), tls.identity.clone(), ctx.env.clone())
                .with_observer(capture.clone());
        let recording = ctx.recording_upgrader(Arc::new(upgrader));
        let conn = ctx.emitter.conn();
        let result = tokio::select! {
            r = recording.upgrade(io, &conn) => Some(r),
            () = ctx.cancel.cancelled() => None,
        };
        if let Some(captured) = capture.take() {
            let raw = match &captured {
                Captured::Completed(info) => Some(info.client_hello_raw.clone()),
                Captured::Failed {
                    client_hello_raw, ..
                } => client_hello_raw.clone(),
            };
            let event = ctx.emitter.event(tls_payload(&captured, None));
            // The hello is stored and the event published behind the handshake: the
            // client's first request does not wait for the recording.
            session.hello(event, raw.unwrap_or_default());
        }
        match result {
            None => Err(SessionEnd::reason("cancelled")),
            Some(Ok((io, summary))) => {
                Metrics::inc(&self.metrics.tls_handshakes);
                let alpn = summary.alpn.clone();
                ctx.emitter.set_tls(summary);
                Ok((io, alpn))
            }
            Some(Err(e)) => {
                Metrics::inc(&self.metrics.tls_failures);
                tracing::debug!(error = %e, "TLS handshake failed");
                Err(SessionEnd::reason("tls_failed"))
            }
        }
    }

    async fn serve_session(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> SessionEnd {
        let mut tls_upgraded = false;
        let session = Arc::new(session::HttpSession::new(self.clone(), ctx.clone()));
        let (io, alpn) = match &self.tls {
            None => (io, None),
            Some(tls) => match self.handshake(tls, io, &ctx, &session).await {
                Ok(v) => {
                    tls_upgraded = true;
                    v
                }
                Err(end) => {
                    session.finish().await;
                    return end;
                }
            },
        };
        let conn = ctx.emitter.conn();
        let mut end = match (alpn.as_deref(), &self.h2) {
            (Some("h2"), Some(persona)) => {
                h2::serve(io, conn, persona.clone(), session.clone(), &ctx).await
            }
            _ => h1::serve(io, conn, self.policy.clone(), session.clone(), &ctx).await,
        };
        session.finish().await;
        // The connection's token exchanges (NTLM is connection-bound) end with it.
        self.runtime.end_session(&ctx.conn.session_id);
        end.tls_upgraded = tls_upgraded;
        end
    }
}

impl ServiceInstance for HttpInstance {
    fn profile(&self) -> Option<String> {
        Some(self.profile.clone())
    }

    fn warnings(&self) -> Vec<String> {
        self.warnings.clone()
    }

    fn serve(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> BoxFuture<'static, SessionEnd> {
        Box::pin(self.serve_session(io, ctx))
    }
}

/// The fact tree as a profile reads it: the persona's, with `addresses.server`, the address a
/// server without a configured name shows as its own (nginx redirects a request without `Host`
/// there). It is the persona's first interface address or, when the persona lists none, the
/// decoy's first address. The persona's list keeps its paths (`addresses.0.ip`).
fn profile_facts(facts: &Value, decoy: &[std::net::IpAddr]) -> Value {
    let mut tree = facts.clone();
    let Some(root) = tree.as_object_mut() else {
        return tree;
    };
    let mut addresses = match root.remove("addresses") {
        Some(Value::Array(items)) => items
            .into_iter()
            .enumerate()
            .map(|(i, v)| (i.to_string(), v))
            .collect(),
        Some(Value::Object(map)) => map,
        _ => serde_json::Map::new(),
    };
    if !addresses.contains_key("server") {
        let own = addresses.get("0").and_then(|a| a.get("ip")).cloned();
        let server = own.or_else(|| decoy.first().map(|ip| Value::String(ip.to_string())));
        if let Some(server) = server {
            addresses.insert("server".into(), server);
        }
    }
    root.insert("addresses".into(), Value::Object(addresses));
    tree
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_measurement_speaks_for_the_tls_persona_it_was_made_with() {
        let m: rsh_profile::spec::GateMeasurement = serde_json::from_value(serde_json::json!({
            "at": "2026-12-23T00:00:00Z",
            "by": "test",
            "content_sha256": "00",
            "tls_personas": [{"name": "nginx/1", "sha256": "AB"}]
        }))
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(tls_not_measured(None, "nginx/1", "ab"), None);
        assert_eq!(tls_not_measured(Some(&m), "nginx/1", "ab"), None);
        assert!(
            tls_not_measured(Some(&m), "nginx/1", "cd")
                .is_some_and(|w| w.contains("not the document"))
        );
        assert!(tls_not_measured(Some(&m), "other/1", "ab").is_some());
    }

    const PERSONA: &str = r#"
persona: gw-edge-01
host: { hostname: gw-edge-01 }
os: { family: other, name: Demo, version: "1" }
timezone: UTC
install_date: 2025-01-01T00:00:00Z
last_boot: 2026-02-27T08:00:00Z
"#;

    /// The fact tree a decoy builds from a persona written as `yaml`.
    fn tree(yaml: &str) -> Value {
        let p = rsh_core::persona::Persona::from_yaml_str(yaml).unwrap_or_else(|e| panic!("{e}"));
        crate::catalog::runtime_facts(&p)
    }

    #[test]
    fn a_profile_reads_the_servers_own_address() {
        let decoy: Vec<std::net::IpAddr> = ["192.0.2.10", "192.0.2.11"]
            .map(|a| a.parse().unwrap_or_else(|e| panic!("{e}")))
            .to_vec();
        let facts = profile_facts(&tree(PERSONA), &decoy);
        assert_eq!(facts["addresses"]["server"], "192.0.2.10");
        assert_eq!(facts["host"]["hostname"], "gw-edge-01");

        let own = format!("{PERSONA}addresses: [{{ ip: 10.0.0.5, interface: eth0 }}]\n");
        let facts = profile_facts(&tree(&own), &decoy);
        assert_eq!(facts["addresses"]["server"], "10.0.0.5");
        assert_eq!(
            rsh_core::persona::lookup(&facts, "addresses.0.interface"),
            Some(&Value::String("eth0".into()))
        );
    }

    /// A persona the platform accepts, with the values a published profile was compiled with as
    /// its free facts, serves that profile: no name the compiler gave a fact is one the
    /// persona's typed fields hide.
    #[test]
    fn every_published_profile_is_served_with_a_platform_persona() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../profiles");
        let dirs = |p: &std::path::Path| -> Vec<std::path::PathBuf> {
            std::fs::read_dir(p)
                .unwrap_or_else(|e| panic!("{}: {e}", p.display()))
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.is_dir())
                .collect()
        };
        let bundles: Vec<_> = dirs(&root)
            .iter()
            .flat_map(|p| dirs(p))
            .map(|v| v.join("bundle"))
            .filter(|b| b.join("manifest.yaml").is_file())
            .collect();
        assert!(bundles.len() >= 4, "{bundles:?}");
        let decoy = ["192.0.2.10".parse().unwrap_or_else(|e| panic!("{e}"))];
        std::thread::scope(|scope| {
            for dir in &bundles {
                scope.spawn(move || {
                    let lab = std::fs::read_to_string(dir.join(".lab/persona-illustrative.yaml"))
                        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
                    // The lab's own address is not something an operator would write.
                    let lab: String = lab
                        .lines()
                        .filter(|l| *l != "addresses:" && !l.starts_with("  server: "))
                        .map(|l| format!("  {l}\n"))
                        .collect();
                    let facts = profile_facts(&tree(&format!("{PERSONA}facts:\n{lab}")), &decoy);
                    let bundle = Bundle::load_dir(dir, &rsh_profile::LoadOptions::default())
                        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
                    let env: Arc<dyn rsh_base::Env> = Arc::new(rsh_base::TestEnv::default());
                    let state = Arc::new(rsh_profile::MemoryStateStore::new(env.clone(), 100));
                    Runtime::new(
                        Arc::new(bundle),
                        DecoyConfig {
                            decoy_id: "dcy_1".into(),
                            facts,
                            enabled_packs: Default::default(),
                            state_ttls: StateTtls::default(),
                        },
                        RuntimeDeps::new(env, state),
                    )
                    .unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
                });
            }
        });
    }
}
