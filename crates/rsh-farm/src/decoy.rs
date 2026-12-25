//! Building one decoy version from the desired state and the local catalogue.
//!
//! A [`BuiltDecoy`] is immutable once built: its persona, its fact tree, and one
//! [`ServiceInstance`] per surface, reachable on every decoy address. A change of the decoy's
//! desired-state entry, of its persona document or of a bundle's manifest gives a new
//! [`BuiltDecoy::fingerprint`], and the reconciler swaps versions atomically.

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;

use parking_lot::Mutex;
use rsh_base::Transport;
use rsh_core::ExposureClass;
use rsh_core::fleet::Decoy;
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use crate::catalog::{Catalog, DocRef, LoadedPersona, ReadScope, runtime_facts};
use crate::error::FarmError;
use crate::frontend::Endpoint;
use crate::services::registry::Registry;
use crate::services::{DecoyContext, ServiceInstance, SharedDeps};
use crate::shared::auth::HoneyAuth;

/// One listening surface of a built decoy.
pub struct Route {
    /// Logical endpoint (decoy address, port, transport).
    pub endpoint: Endpoint,
    /// Engine name.
    pub engine: &'static str,
    /// Surface protocol (`http`, `https`…).
    pub protocol: String,
    /// The built service.
    pub instance: Arc<dyn ServiceInstance>,
}

impl std::fmt::Debug for Route {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Route")
            .field("endpoint", &self.endpoint)
            .field("engine", &self.engine)
            .field("protocol", &self.protocol)
            .finish_non_exhaustive()
    }
}

/// A built decoy version.
pub struct BuiltDecoy {
    /// Decoy id.
    pub id: String,
    /// The desired-state entry.
    pub decoy: Decoy,
    /// Persona slug (events).
    pub persona_slug: String,
    /// Exposure class (events).
    pub exposure: ExposureClass,
    /// Digest of everything the build depended on.
    pub fingerprint: String,
    /// Catalogue documents the services read while building (their digests are in
    /// [`Self::fingerprint`]; editing one rebuilds the decoy at the next reconcile).
    pub documents: Vec<DocRef>,
    /// Surfaces.
    pub routes: Vec<Route>,
    /// Surfaces no service serves (left closed), as `protocol/transport:port`.
    pub unsupported: Vec<String>,
    /// Session cap from the decoy (none today: the node limit applies).
    pub session_cap: Option<usize>,
    /// The persona's credential policy; its emitters redact the persona's passwords from
    /// every event ([`HoneyAuth::redact`]).
    pub auth: Arc<HoneyAuth>,
    life: Arc<Lifetime>,
}

/// What every version of one decoy shares, so that a kill or a removal reaches a session
/// opened before the decoy was edited.
#[derive(Debug)]
struct Lifetime {
    node: CancellationToken,
    state: Mutex<Sessions>,
}

#[derive(Debug)]
struct Sessions {
    /// Parent of the session tokens; cancelled for as long as the decoy is killed.
    token: CancellationToken,
    killed: Option<String>,
}

impl Lifetime {
    fn new(node: &CancellationToken) -> Arc<Self> {
        Arc::new(Self {
            node: node.clone(),
            state: Mutex::new(Sessions {
                token: node.child_token(),
                killed: None,
            }),
        })
    }
}

impl std::fmt::Debug for BuiltDecoy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BuiltDecoy")
            .field("id", &self.id)
            .field("fingerprint", &self.fingerprint)
            .field("routes", &self.routes)
            .field("unsupported", &self.unsupported)
            .finish_non_exhaustive()
    }
}

impl BuiltDecoy {
    /// A token for a new session: cancelled when the decoy is removed or killed, or when the
    /// node stops; already cancelled while the decoy is killed.
    pub fn session_token(&self) -> CancellationToken {
        self.life.state.lock().token.child_token()
    }

    /// Stops every session of the decoy, of this version and earlier ones (removal).
    pub fn stop(&self) {
        self.life.state.lock().token.cancel();
    }

    /// Engages (`Some(reason)`) or releases (`None`) this decoy's kill switch. Engaging
    /// cancels its sessions; releasing lets new sessions in.
    pub fn set_killed(&self, reason: Option<String>) {
        let mut s = self.life.state.lock();
        match (s.killed.is_some(), reason.is_some()) {
            (false, true) => s.token.cancel(),
            (true, false) => s.token = self.life.node.child_token(),
            _ => {}
        }
        s.killed = reason;
    }

    /// The kill reason, when the decoy's kill switch is engaged.
    pub fn killed(&self) -> Option<String> {
        self.life.state.lock().killed.clone()
    }

    /// Makes this version the successor of `previous`: one kill state and one parent token
    /// for the sessions of both.
    pub(crate) fn succeed(&mut self, previous: &BuiltDecoy) {
        self.life = previous.life.clone();
    }
}

/// The digest of a decoy's inputs: the desired-state entry, the persona, the bundles and
/// every catalogue document its services read (`documents`: document and SHA-256).
pub fn fingerprint(
    decoy: &Decoy,
    persona: &LoadedPersona,
    bundles: &[String],
    documents: &BTreeMap<DocRef, String>,
) -> String {
    let mut h = Sha256::new();
    h.update(serde_json::to_vec(decoy).unwrap_or_default());
    h.update([0]);
    h.update(persona.digest.as_bytes());
    for b in bundles {
        h.update([0]);
        h.update(b.as_bytes());
    }
    for (doc, digest) in documents {
        h.update([1]);
        h.update(doc.to_string().as_bytes());
        h.update(b"=");
        h.update(digest.as_bytes());
    }
    hex::encode(h.finalize())
}

/// Inputs of a build that do not change per decoy.
pub struct BuildInputs<'a> {
    /// Local catalogue.
    pub catalog: &'a Catalog,
    /// Services.
    pub registry: &'a Registry,
    /// Node dependencies.
    pub shared: &'a SharedDeps,
    /// Parent of every session token (the node's).
    pub parent: &'a CancellationToken,
}

/// The fingerprint `decoy` would have now, given the catalogue documents its running
/// version read (`documents`, re-digested as they are on disk): equal to that version's
/// [`BuiltDecoy::fingerprint`] exactly when none of its inputs changed.
pub fn input_fingerprint(
    decoy: &Decoy,
    catalog: &Catalog,
    documents: &[DocRef],
) -> Result<String, FarmError> {
    let persona = catalog.persona(&decoy.persona)?;
    let mut digests = Vec::new();
    for b in &decoy.profiles {
        let bundle = catalog.bundle(&b.profile)?;
        digests.push(format!("{}={}", b.profile, bundle.digest()));
    }
    let docs: BTreeMap<DocRef, String> = documents
        .iter()
        .map(|d| (d.clone(), catalog.document_digest(d)))
        .collect();
    Ok(fingerprint(decoy, &persona, &digests, &docs))
}

/// One route per decoy address for `surface`.
fn push_routes(
    routes: &mut Vec<Route>,
    seen: &mut HashSet<Endpoint>,
    decoy: &Decoy,
    surface: &rsh_core::fleet::Surface,
    engine: &'static str,
    instance: &Arc<dyn ServiceInstance>,
) -> Result<(), String> {
    for addr in &decoy.addresses {
        let endpoint = Endpoint {
            addr: SocketAddr::new(*addr, surface.port),
            transport: surface.transport,
        };
        if !seen.insert(endpoint) {
            return Err(format!("two surfaces on {endpoint}"));
        }
        routes.push(Route {
            endpoint,
            engine,
            protocol: surface.protocol.clone(),
            instance: instance.clone(),
        });
    }
    Ok(())
}

/// Builds a decoy version.
pub fn build(decoy: &Decoy, inputs: &BuildInputs<'_>) -> Result<BuiltDecoy, FarmError> {
    let id = decoy.id.to_string();
    // The one exception to deny-all the farm cannot make: refused, never silently ignored.
    if let Some(cb) = &decoy.egress.controlled_callback {
        return Err(FarmError::build(
            &id,
            format!(
                "egress.controlled_callback to {} is not provided by this farm (no path leaves \
                 a twin network but the fake internet): remove it from the decoy",
                cb.destination
            ),
        ));
    }
    let persona = inputs.catalog.persona(&decoy.persona)?;
    let facts = runtime_facts(&persona.persona);
    let auth = HoneyAuth::from_persona(&persona.persona);
    let twin = inputs
        .shared
        .twins
        .as_ref()
        .and_then(|t| t.decoy_twin(decoy));
    let handover = inputs
        .shared
        .config
        .twins
        .as_ref()
        .and_then(|t| t.stream.as_ref());
    let mut routes = Vec::new();
    let mut unsupported = Vec::new();
    let mut bundle_digests = Vec::new();
    let mut seen = HashSet::new();
    let reads = ReadScope::begin();
    for binding in &decoy.profiles {
        let bundle = inputs.catalog.bundle(&binding.profile)?;
        bundle_digests.push(format!("{}={}", binding.profile, bundle.digest()));
        for surface in &binding.surfaces {
            let Some(service) = inputs.registry.find(&surface.protocol, surface.transport) else {
                // A protocol with no engine may still be relayed to a twin (twin first).
                if let Some(instance) = crate::handover::wrap(
                    None,
                    decoy,
                    surface,
                    twin.as_ref(),
                    inputs.shared.twins.as_ref(),
                    handover,
                ) {
                    push_routes(
                        &mut routes,
                        &mut seen,
                        decoy,
                        surface,
                        "twin-relay",
                        &instance,
                    )
                    .map_err(|e| FarmError::build(&id, e))?;
                    continue;
                }
                unsupported.push(format!(
                    "{}/{}:{}",
                    surface.protocol,
                    match surface.transport {
                        Transport::Tcp => "tcp",
                        Transport::Udp => "udp",
                    },
                    surface.port
                ));
                continue;
            };
            let ctx = DecoyContext {
                decoy,
                persona: &persona,
                facts: &facts,
                binding,
                surface,
                catalog: inputs.catalog,
                auth: &auth,
                twin: twin.clone(),
                shared: inputs.shared,
            };
            let instance = service.build(&ctx).map_err(|e| {
                FarmError::build(
                    &id,
                    format!("{} port {}: {e}", surface.protocol, surface.port),
                )
            })?;
            let instance = crate::handover::wrap(
                Some(instance.clone()),
                decoy,
                surface,
                twin.as_ref(),
                inputs.shared.twins.as_ref(),
                handover,
            )
            .unwrap_or(instance);
            push_routes(
                &mut routes,
                &mut seen,
                decoy,
                surface,
                service.name(),
                &instance,
            )
            .map_err(|e| FarmError::build(&id, e))?;
        }
    }
    if !unsupported.is_empty() {
        tracing::warn!(decoy = %id, surfaces = ?unsupported, "surfaces without a service stay closed");
    }
    let documents = reads.finish();
    let fingerprint = fingerprint(decoy, &persona, &bundle_digests, &documents);
    Ok(BuiltDecoy {
        id,
        decoy: decoy.clone(),
        persona_slug: persona.persona.persona.clone(),
        exposure: decoy.exposure,
        fingerprint,
        documents: documents.into_keys().collect(),
        routes,
        unsupported,
        session_cap: None,
        auth: Arc::new(auth),
        life: Lifetime::new(inputs.parent),
    })
}
