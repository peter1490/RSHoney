//! FTP and implicit FTPS, backed by `rsh-proto-ftp`.
//!
//! One [`FtpInstance`] per surface of a decoy version. Everything the client sees comes from
//! documents named by the service descriptor `descriptor("ftp", <profile name>)` (see
//! [`descriptor`] and `README.md` in this directory): the engine persona (greeting, replies,
//! FEAT, SYST, listing formats, limits, passive and active behaviour), the TLS persona and
//! certificate (AUTH TLS, protected data connections, implicit FTPS), and the file-system
//! manifest.
//!
//! * credentials (`USER`/`PASS`) go to the decoy's honey accounts
//!   ([`HoneyAuth`](crate::shared::auth::HoneyAuth)) and become `rshoney.credential` events;
//!   anonymous logins follow the persona's `anonymous` section and are reported the same way;
//! * every command becomes an `rshoney.line` event (listing, transfer, data-connection and
//!   login details folded in), every protocol anomaly an `rshoney.anomaly`;
//! * each actor works on a copy-on-write overlay of the decoy's rsh-vfs tree ([`vfs`]);
//!   uploads (`STOR`, `APPE`, `STOU`) land there and are stored in the recording (capped) and
//!   reported as `rshoney.file`; nothing uploaded is executed or interpreted;
//! * passive mode opens listeners through the node's data-listener hook
//!   (`SessionCtx::data_listeners`), accepting only the control peer unless the descriptor
//!   says otherwise; active mode (`PORT`, `EPRT`) is never dialled: the persona's refusal is
//!   sent and an `active_mode_target` anomaly carries the target;
//! * `ctx.cancel` makes the engine send its persona's shutdown reply and ends data
//!   connections.

pub mod bridge;
pub mod descriptor;
pub mod identity;
pub mod vfs;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use rsh_base::{BoxFuture, BoxedIo, Transport};
use rsh_proto_ftp::{
    Announce, FsSeed, FtpFileSystem, FtpHandler, FtpPersona, MemoryFs, OverlayRegistry,
    UnixIdentity,
};
use rsh_vfs::{Actor, BaseTree, Manifest, NullObserver, Ownership, TemplateProvider, Vfs};

use self::bridge::{
    Bridge, BridgeParts, ControlSession, FtpTls, HoneyPaths, Pump, close_reason, handshake,
};
use self::descriptor::{FtpDescriptor, MANIFEST_KIND, PERSONA_KIND, SEED_KIND, TlsRef};
use crate::catalog::world::files;
use crate::catalog::world::{Collection, DecoyWorld};
use crate::services::{DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd};
use crate::shared::auth::HoneyAuth;
use crate::shared::overlay::{StateOverlayStore, actor_quota_warning, externalised_warning};

/// Engine name in events and metrics.
pub const ENGINE: &str = "ftp";
/// Descriptor kind of the service descriptor.
pub const DESCRIPTOR_KIND: &str = "ftp";
/// Protocols served with TLS from the first byte.
const IMPLICIT_TLS: &[&str] = &["ftps"];

/// The FTP service.
#[derive(Debug, Default, Clone, Copy)]
pub struct FtpService;

impl Service for FtpService {
    fn name(&self) -> &'static str {
        ENGINE
    }

    fn protocols(&self) -> &'static [&'static str] {
        &["ftp", "ftps"]
    }

    fn transports(&self) -> &'static [Transport] {
        &[Transport::Tcp]
    }

    fn build(&self, ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        FtpInstance::build(ctx).map(|i| Arc::new(i) as Arc<dyn ServiceInstance>)
    }
}

/// The service, for the registry.
pub fn service() -> Arc<dyn Service> {
    Arc::new(FtpService)
}

/// Name of the per-decoy client counter in the node's [`DecoyScope`](crate::shared::scope).
const CLIENTS: &str = "ftp-clients";

/// The file system sessions see.
pub enum FsBackend {
    /// An rsh-vfs tree with per-actor overlays kept in the node's state store.
    Vfs(Arc<Vfs>),
    /// An engine seed with per-actor in-memory overlays.
    Seed(Arc<OverlayRegistry>),
}

/// One built FTP surface.
pub struct FtpInstance {
    profile: String,
    persona: Arc<FtpPersona>,
    desc: FtpDescriptor,
    tls: Option<Arc<FtpTls>>,
    implicit: bool,
    fs: FsBackend,
    identities: Arc<BTreeMap<String, UnixIdentity>>,
    owners: Arc<Owners>,
    honeytokens: Arc<HoneyPaths>,
    clients: Arc<AtomicU32>,
    auth: Arc<HoneyAuth>,
    warnings: Vec<String>,
}

impl std::fmt::Debug for FtpInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let fs = match &self.fs {
            FsBackend::Vfs(v) => format!("vfs:{}", v.fs_id()),
            FsBackend::Seed(_) => "seed".to_owned(),
        };
        f.debug_struct("FtpInstance")
            .field("profile", &self.profile)
            .field("tls", &self.tls.is_some())
            .field("implicit_tls", &self.implicit)
            .field("fs", &fs)
            .finish_non_exhaustive()
    }
}

/// Counts a session among the decoy's connected clients while it lives.
struct ClientSlot(Arc<AtomicU32>);

impl ClientSlot {
    /// Counts one more client; the count including it.
    fn enter(c: &Arc<AtomicU32>) -> (Self, u32) {
        let n = c.fetch_add(1, Ordering::AcqRel).saturating_add(1);
        (Self(c.clone()), n)
    }
}

impl Drop for ClientSlot {
    fn drop(&mut self) {
        let _ = self
            .0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                Some(n.saturating_sub(1))
            });
    }
}

fn descriptor_text(ctx: &DecoyContext<'_>, kind: &str, name: &str) -> Result<String, String> {
    ctx.catalog
        .descriptor(kind, name)
        .map_err(|e| format!("ftp service: {e}"))
}

fn resolve_tls(
    ctx: &DecoyContext<'_>,
    implicit: bool,
    named: Option<&TlsRef>,
    warnings: &mut Vec<String>,
) -> Result<Option<Arc<FtpTls>>, String> {
    let tls = crate::shared::tls::resolve_tls(ctx, named, warnings)?;
    if tls.is_none() && implicit {
        return Err(format!(
            "{} surface on port {} has no tls block and the ftp descriptor names no tls",
            ctx.surface.protocol, ctx.surface.port
        ));
    }
    Ok(tls)
}

/// The file system, the identities its `/etc/passwd` and `/etc/group` give (`None` when it
/// has no readable passwd file) and the honeytoken files of its manifest.
type BuiltFs = (
    FsBackend,
    Option<BTreeMap<String, UnixIdentity>>,
    HoneyPaths,
    Owners,
);

/// What the new entries of each account belong to, on a decoy that lives in a world.
type Owners = BTreeMap<String, Ownership>;

/// Largest world file kept whole in the blob cache.
const MAX_WORLD_BLOB_CACHE: u64 = 32 << 20;

fn build_fs(
    ctx: &DecoyContext<'_>,
    desc: &FtpDescriptor,
    warnings: &mut Vec<String>,
) -> Result<BuiltFs, String> {
    let fs = &desc.filesystem;
    if fs.world.is_some() && fs.manifest.is_none() {
        return Err(
            "ftp service: filesystem.world needs a manifest (an engine seed takes nothing \
             from a world)"
                .into(),
        );
    }
    if let Some(name) = &fs.seed {
        let text = descriptor_text(ctx, SEED_KIND, name)?;
        let seed: FsSeed = serde_yaml_ng::from_str(&text)
            .map_err(|e| format!("ftp service: {SEED_KIND}/{name}: {e}"))?;
        let ids = identity::from_seed(&seed);
        let base = MemoryFs::from_seed(&seed)
            .map_err(|e| format!("ftp service: {SEED_KIND}/{name}: {e}"))?;
        let registry = OverlayRegistry::new(
            Arc::new(base) as Arc<dyn FtpFileSystem>,
            fs.overlay.unwrap_or_default(),
            fs.max_actors.unwrap_or(1),
        );
        return Ok((
            FsBackend::Seed(Arc::new(registry)),
            ids,
            HoneyPaths::new(),
            Owners::new(),
        ));
    }
    let (Some(manifest_name), Some(config)) = (&fs.manifest, &fs.config) else {
        return Err("ftp service: the descriptor names no file system".into());
    };
    let text = descriptor_text(ctx, MANIFEST_KIND, manifest_name)?;
    let mut manifest = Manifest::from_yaml(&text)
        .map_err(|e| format!("ftp service: manifest {manifest_name}: {e}"))?;
    let mut config = config.clone();
    let mut blobs = None;
    // A world has many accounts, and the one the descriptor's `new_entries` names need not
    // be any of them.
    let mut owners = Owners::new();
    if let Some(world) = &fs.world {
        let view = DecoyWorld::open(&ctx.persona.persona, ctx.catalog)
            .map_err(|e| format!("ftp service: {e}"))?;
        let merged = files::merge(
            &view,
            world,
            &[
                Collection::FileTrees,
                Collection::Shells,
                Collection::LogStreams,
            ],
            &mut manifest,
            None,
        )
        .map_err(|e| format!("ftp service: filesystem.world: {e}"))?;
        config.limits.blob_cache_bytes = config
            .limits
            .blob_cache_bytes
            .max(merged.largest.min(MAX_WORLD_BLOB_CACHE));
        warnings.extend(merged.warnings);
        blobs = Some(merged.blobs);
        owners = merged
            .owners
            .into_iter()
            .map(|(account, o)| {
                let own = Ownership {
                    uid: Some(o.uid),
                    gid: Some(o.gid),
                    owner: Some(o.name),
                    group: o.group,
                };
                (account, own)
            })
            .collect();
    }
    let ids = identity::from_manifest(&manifest);
    let honeytokens: HoneyPaths = manifest
        .entries
        .iter()
        .filter_map(|e| {
            let h = e.honeytoken.as_ref()?;
            let path = format!(
                "/{}",
                e.path
                    .split('/')
                    .filter(|p| !p.is_empty())
                    .collect::<Vec<_>>()
                    .join("/")
            );
            Some((path, (h.id.clone(), h.kind.clone())))
        })
        .collect();
    let base = BaseTree::from_manifest(manifest)
        .map_err(|e| format!("ftp service: manifest {manifest_name}: {e}"))?;
    let store =
        StateOverlayStore::for_config(ctx.shared.state.clone(), &ctx.decoy.id.to_string(), &config);
    let mut builder = Vfs::builder(Arc::new(base), config.clone(), ctx.shared.env.clone())
        .overlay_store(Arc::new(store))
        .observer(Arc::new(NullObserver));
    if let Some(blobs) = blobs {
        builder = builder.blob_store(blobs);
    }
    for (name, template) in &fs.providers {
        builder = builder.provider(name.clone(), Arc::new(TemplateProvider::new(template)));
    }
    let vfs = builder
        .build()
        .map_err(|e| format!("ftp service: file system: {e}"))?;
    Ok((FsBackend::Vfs(Arc::new(vfs)), ids, honeytokens, owners))
}

/// What the persona says about passive mode that belongs to the deployment, not to the
/// product: the announced address is the decoy's (the control connection's local address,
/// or the listener's, which is the decoy address too), never a fixed one captured in a lab;
/// the port range is the node's (`frontend.data_listeners`), never the lab's.
fn deployment_passive(persona_name: &str, persona: &mut FtpPersona, warnings: &mut Vec<String>) {
    if let Announce::Fixed { address } = persona.passive.announce {
        warnings.push(format!(
            "FTP persona {persona_name} announces the fixed passive address {address}: the \
             decoy's own address is announced instead"
        ));
        persona.passive.announce = Announce::ControlLocal;
    }
    if let Some(r) = persona.passive.port_range.take() {
        warnings.push(format!(
            "FTP persona {persona_name} names passive ports {}-{}: the node's \
             frontend.data_listeners range is used instead",
            r.min, r.max
        ));
    }
}

/// Problems that do not prevent serving: the persona against the node and the descriptor.
fn check_persona(
    ctx: &DecoyContext<'_>,
    persona_name: &str,
    persona: &FtpPersona,
    desc: &FtpDescriptor,
    warnings: &mut Vec<String>,
) {
    let node = &ctx.shared.config.frontend.data_listeners;
    let passive = persona.passive.pasv.is_some() || persona.passive.epsv.is_some();
    if passive && !node.enabled {
        warnings.push(format!(
            "FTP persona {persona_name} offers passive mode but frontend.data_listeners is \
             disabled: every PASV/EPSV gets the persona's unavailable reply"
        ));
    }
    if desc.data.any_peer && !persona.passive.check_peer {
        warnings.push(format!(
            "data.any_peer with FTP persona {persona_name} (check_peer off): data connections \
             from any address are served"
        ));
    }
    if !ctx.persona.persona.accounts.iter().any(|a| {
        !a.disabled
            && a.services
                .iter()
                .any(|s| s == "*" || s.eq_ignore_ascii_case(rsh_proto_ftp::SERVICE))
    }) {
        warnings.push("no persona account accepts ftp: every non-anonymous login fails".into());
    }
    let host = &ctx.persona.persona.host;
    let name = &persona.identity.hostname;
    if !host.hostname.eq_ignore_ascii_case(name)
        && !host
            .fqdn
            .as_deref()
            .is_some_and(|f| f.eq_ignore_ascii_case(name))
    {
        warnings.push(format!(
            "FTP persona host name {name} is neither the decoy persona's host name nor its FQDN"
        ));
    }
}

impl FtpInstance {
    /// Builds the instance for one surface. Every input is read through the catalogue
    /// (reload); a missing or invalid document is an error naming it.
    pub fn build(ctx: &DecoyContext<'_>) -> Result<Self, String> {
        let mut warnings = Vec::new();
        let profile = ctx.binding.profile.name();
        let text = descriptor_text(ctx, DESCRIPTOR_KIND, profile)?;
        let desc = FtpDescriptor::parse(&text)
            .map_err(|e| format!("ftp service: descriptor {DESCRIPTOR_KIND}/{profile}: {e}"))?;
        let (persona_name, tls_ref) = desc.for_protocol(&ctx.surface.protocol);
        let persona_text = descriptor_text(ctx, PERSONA_KIND, persona_name)?;
        let mut persona: FtpPersona = serde_yaml_ng::from_str(&persona_text)
            .map_err(|e| format!("ftp service: FTP persona {persona_name}: {e}"))?;
        persona
            .validate()
            .map_err(|e| format!("ftp service: FTP persona {persona_name}: {e}"))?;
        let implicit = IMPLICIT_TLS
            .iter()
            .any(|p| ctx.surface.protocol.eq_ignore_ascii_case(p));
        let tls = resolve_tls(ctx, implicit, tls_ref, &mut warnings)?;
        if persona.tls.is_some() && tls.is_none() {
            return Err(format!(
                "ftp service: FTP persona {persona_name} offers AUTH TLS but neither the \
                 surface nor the ftp descriptor names TLS"
            ));
        }
        deployment_passive(persona_name, &mut persona, &mut warnings);
        check_persona(ctx, persona_name, &persona, &desc, &mut warnings);
        let (fs, fs_ids, honeytokens, owners) = build_fs(ctx, &desc, &mut warnings)?;
        if let Some(w) = desc
            .filesystem
            .vfs_config()
            .and_then(|c| externalised_warning("ftp service", c))
        {
            warnings.push(w);
        }
        if let Some(w) = desc
            .filesystem
            .vfs_config()
            .and_then(|c| actor_quota_warning("ftp service", c))
        {
            warnings.push(w);
        }
        let identities = match (&desc.unix_identities, fs_ids) {
            (Some(ids), _) => ids.clone(),
            (None, Some(ids)) => ids,
            (None, None) => {
                if persona.unix_permissions {
                    warnings.push(format!(
                        "FTP persona {persona_name} checks Unix permissions but neither the \
                         descriptor (unix_identities) nor the file system (/etc/passwd) \
                         gives an identity: principals get none"
                    ));
                }
                BTreeMap::new()
            }
        };
        let clients =
            ctx.shared
                .scope
                .get_or_insert_with(&ctx.decoy.id.to_string(), CLIENTS, || AtomicU32::new(0));
        Ok(Self {
            profile: ctx.binding.profile.to_string(),
            persona: Arc::new(persona),
            tls,
            implicit,
            fs,
            identities: Arc::new(identities),
            owners: Arc::new(owners),
            honeytokens: Arc::new(honeytokens),
            clients,
            auth: Arc::new(ctx.auth.clone()),
            desc,
            warnings,
        })
    }

    /// The key of the actor's overlay: the node's actor key, else the session alone.
    fn actor(ctx: &SessionCtx) -> Actor {
        let id = ctx
            .actor
            .clone()
            .unwrap_or_else(|| format!("session:{}", ctx.conn.session_id));
        Actor::new(id).with_session(ctx.conn.session_id.clone())
    }

    async fn serve_session(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> SessionEnd {
        let (_slot, clients) = ClientSlot::enter(&self.clients);
        let (pump, task) = Pump::start(&ctx, self.desc.capture.event_queue, bridge::EVENT_QUEUE);
        let mut control_session = None;
        let (io, conn) = match (&self.tls, self.implicit) {
            (Some(tls), true) => {
                let conn = ctx.emitter.conn();
                match handshake(tls, io, &conn, &ctx, &pump, true).await {
                    Ok((io, _, info)) => {
                        control_session = info.map(|i| ControlSession::of(&i, &tls.persona));
                        (io, ctx.emitter.conn())
                    }
                    Err(_) => {
                        pump.finish(task).await;
                        return SessionEnd::reason(if ctx.cancel.is_cancelled() {
                            "cancelled"
                        } else {
                            "tls_failed"
                        });
                    }
                }
            }
            _ => (io, ctx.emitter.conn()),
        };
        let actor = Self::actor(&ctx);
        let mut uploads: Option<Arc<vfs::ActorFs>> = None;
        let fs: Arc<dyn FtpFileSystem> = match &self.fs {
            FsBackend::Vfs(v) => {
                let a = Arc::new(vfs::ActorFs::with_owners(
                    v.clone(),
                    actor.clone(),
                    self.owners.clone(),
                ));
                uploads = Some(a.clone());
                a
            }
            FsBackend::Seed(r) => r.get(&actor.id),
        };
        let bridge = Arc::new(Bridge::new(BridgeParts {
            ctx: ctx.clone(),
            pump: pump.clone(),
            auth: self.auth.clone(),
            fs,
            logins: uploads.clone(),
            data: self.desc.data,
            capture: self.desc.capture,
            tls: self.tls.clone(),
            implicit: self.implicit,
            control_session,
            identities: self.identities.clone(),
            honeytokens: self.honeytokens.clone(),
            clients,
        }));
        let result = rsh_proto_ftp::serve_connection(
            io,
            conn,
            self.persona.clone(),
            bridge.clone() as Arc<dyn FtpHandler>,
            ctx.env.clone(),
        )
        .await;
        // Uploads the engine abandoned (connection lost mid-transfer) keep a handle until
        // here: closed before the overlay is saved.
        if let Some(a) = &uploads {
            a.close_all().await;
        }
        if let FsBackend::Vfs(v) = &self.fs
            && let Err(e) = crate::shared::overlay::end_session(v, &actor).await
        {
            tracing::debug!(error = %e, "ftp: actor overlay not saved");
        }
        bridge.finish();
        drop(bridge);
        pump.finish(task).await;
        match result {
            Ok(summary) => SessionEnd {
                close_reason: close_reason(&summary.end_reason, ctx.cancel.is_cancelled()),
                tls_upgraded: summary.tls.is_some(),
            },
            Err(e) => {
                tracing::warn!(error = %e, "FTP persona refused at session start");
                SessionEnd::reason("engine_error")
            }
        }
    }
}

impl ServiceInstance for FtpInstance {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The node runs every session in a task of its own: the session future must be `Send`.
    #[test]
    fn the_session_future_is_send() {
        fn send<T: Send>(_: &T) {}
        fn check(i: Arc<FtpInstance>, io: BoxedIo, ctx: SessionCtx) {
            let f = i.serve_session(io, ctx);
            send(&f);
        }
        let _ = check;
    }

    #[test]
    fn lab_passive_settings_give_way_to_the_deployment() {
        let text = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../rsh-proto-ftp/tests/fixtures/captured-vsftpd-3.0.5/persona.yaml"),
        )
        .unwrap_or_default();
        let Ok(mut p) = serde_yaml_ng::from_str::<FtpPersona>(&text) else {
            return; // the engine crate's fixture moved: nothing to check here
        };
        p.passive.announce = Announce::Fixed {
            address: std::net::IpAddr::from([10, 231, 9, 10]),
        };
        let mut w = Vec::new();
        deployment_passive("captured", &mut p, &mut w);
        assert_eq!(p.passive.announce, Announce::ControlLocal);
        assert!(p.passive.port_range.is_none());
        assert_eq!(w.len(), 2, "{w:?}");
    }

    #[test]
    fn claims_its_protocols_over_tcp() {
        let s = service();
        assert_eq!(s.name(), ENGINE);
        assert_eq!(s.protocols(), &["ftp", "ftps"]);
        assert_eq!(s.transports(), &[Transport::Tcp]);
        assert!(IMPLICIT_TLS.iter().all(|p| s.protocols().contains(p)));
    }
}
