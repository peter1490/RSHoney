//! SMB2/3 file service, backed by `rsh-proto-smb`.
//!
//! One [`SmbInstance`] per surface of a decoy version. Everything a client sees comes from
//! catalogue documents named by the service descriptor `descriptor("smb", <profile name>)`
//! (see [`descriptor`] and `README.md` in this directory): the engine persona (dialects,
//! security mode, shares and their access per session kind, pipes, status codes, limits),
//! the NTLM persona of `SESSION_SETUP`, and one rsh-vfs manifest per disk share.
//!
//! * every authentication attempt becomes a `rshoney.credential` event with its offline
//!   analysis material (NTLMv2 response in cracking-tool form); the decision is
//!   [`HoneyAuth`](crate::shared::auth::HoneyAuth)'s, anonymous and guest sessions are what the persona says;
//! * disk shares are rsh-vfs worlds: each actor sees the share through a private overlay,
//!   writes never leave it, and a written file is stored in the recording at close and
//!   reported as `rshoney.file` (never executed or interpreted). Attacker paths only ever
//!   reach the virtual filesystem: `..`, device names, streams, long names and other servers
//!   are refused by the engine or the VFS;
//! * opening or reading a manifest honey file emits `rshoney.honeytoken`;
//! * negotiate requests (bytes, client GUID, dialects, contexts), tree connects, opens,
//!   listings, pipe binds and RPC calls (share enumeration) become `rshoney.smb` events;
//!   anomalies become `rshoney.anomaly`;
//! * `ctx.cancel` ends the session at once.
//!
//! [`common`] also holds the building blocks of the RDP service.

mod deep;
pub mod descriptor;
mod scopes;
mod shares;
mod telemetry;

use std::collections::BTreeMap;
use std::sync::Arc;

use rsh_base::{BoxFuture, BoxedIo, TokenExchangeFactory, Transport};
use rsh_proto_smb::persona::{ShareKind, SharePersona};
use rsh_proto_smb::{SmbHandler, SmbPersona};
use rsh_vfs::{Actor, BlobStore, Manifest};
use rsh_world::model::TreeKind;

use self::descriptor::{MANIFEST_KIND, PERSONA_KIND, ShareSpec, SmbDescriptor, WorldShares};
use self::scopes::Scopes;
use self::shares::{OpenFiles, Router, ShareWorld, TokenHits};
use self::telemetry::{QUEUE, SessionHandler, Shares, Telemetry, TelemetryDeps, Work};
use crate::catalog::world::{Collection, DecoyWorld, files};
use crate::services::{DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd};
use crate::shared::overlay::{StateOverlayStore, actor_quota_warning, externalised_warning};
use crate::shared::windows::{any_account_for, label, load_descriptor, ntlm_factory};

pub use self::telemetry::SERVICE as ENGINE;

/// Descriptor kind of the service descriptor.
pub const DESCRIPTOR_KIND: &str = "smb";

/// The SMB service.
#[derive(Debug, Default, Clone, Copy)]
pub struct SmbService;

impl Service for SmbService {
    fn name(&self) -> &'static str {
        ENGINE
    }

    fn protocols(&self) -> &'static [&'static str] {
        &["smb", "netbios-ssn"]
    }

    fn transports(&self) -> &'static [Transport] {
        &[Transport::Tcp]
    }

    fn build(&self, ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        SmbInstance::build(ctx).map(|i| Arc::new(i) as Arc<dyn ServiceInstance>)
    }
}

/// The service, for the registry.
pub fn service() -> Arc<dyn Service> {
    Arc::new(SmbService)
}

/// One built SMB surface.
pub struct SmbInstance {
    profile: String,
    persona: Arc<SmbPersona>,
    ntlm: Arc<dyn TokenExchangeFactory>,
    deps: TelemetryDeps,
    router: Arc<Router>,
    scopes: Scopes,
    /// Where sessions run when a share takes trees too deep for a worker's stack.
    deep: Option<&'static tokio::runtime::Runtime>,
    warnings: Vec<String>,
}

impl std::fmt::Debug for SmbInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmbInstance")
            .field("profile", &self.profile)
            .field("shares", &self.deps.shares.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// Whether some session kind may connect to the share.
fn reachable(s: &SharePersona) -> bool {
    s.access.anonymous.is_some() || s.access.guest.is_some() || s.access.authenticated.is_some()
}

/// What `--check` should know about the filesystem behind share `name`.
fn share_warnings(
    name: &str,
    spec: &ShareSpec,
    world: &ShareWorld,
    writable: bool,
    warnings: &mut Vec<String>,
) {
    let what = format!("share {name}");
    warnings.extend(externalised_warning(&what, &spec.config));
    warnings.extend(actor_quota_warning(&what, &spec.config));
    if writable && world.vfs().config().read_only {
        warnings.push(format!(
            "share {name} is writable in the persona but its filesystem is read-only: writes fail with the descriptor's read-only status"
        ));
    }
}

/// Most accounts a per-user home share with world content is built for.
const MAX_WORLD_HOMES: usize = 256;
/// Most shares made from the world's share trees.
const MAX_WORLD_SHARES: usize = 64;
/// Largest world file kept whole in a share's blob cache.
const MAX_WORLD_BLOB_CACHE: u64 = 32 << 20;

/// Whether `name` can be a share name.
fn share_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= 80
        && !name
            .chars()
            .any(|c| c.is_control() || "\\/:*?\"<>|+=;,[]".contains(c))
}

/// Adds to `persona` a disk share for each share tree of the world that `spec` selects, with
/// the settings of the share `spec.like`, and returns each one's filesystem.
fn add_world_shares(
    ctx: &DecoyContext<'_>,
    spec: &WorldShares,
    persona: &mut SmbPersona,
    desc: &SmbDescriptor,
) -> Result<Vec<(String, ShareSpec)>, String> {
    let Some(files) = &spec.spec.world else {
        return Err("spec.world is needed: it names the share trees".into());
    };
    let at = persona
        .shares
        .iter()
        .position(|s| s.kind == ShareKind::Disk && s.name.eq_ignore_ascii_case(&spec.like))
        .ok_or_else(|| format!("like: {} is not a disk share of the persona", spec.like))?;
    let Some(like) = persona.shares.get(at).cloned() else {
        return Err("like: no such share".into());
    };
    let view = DecoyWorld::open(&ctx.persona.persona, ctx.catalog)?;
    let selection = view.select(&files.roots, &[Collection::FileTrees])?;
    let mut out: Vec<(String, ShareSpec)> = Vec::new();
    let mut at = at;
    for tree in selection.trees.iter().filter(|t| t.kind == TreeKind::Share) {
        let name = tree.name.as_str();
        if !share_name_ok(name) {
            return Err(format!("`{name}` (tree {}) is not a share name", tree.id));
        }
        // An explicit share of the persona or of the descriptor wins.
        if persona
            .shares
            .iter()
            .any(|s| s.name.eq_ignore_ascii_case(name))
            || desc.shares.keys().any(|n| n.eq_ignore_ascii_case(name))
        {
            continue;
        }
        if out.len() >= MAX_WORLD_SHARES {
            return Err(format!("more than {MAX_WORLD_SHARES} share trees selected"));
        }
        let mut share = like.clone();
        share.name = name.to_owned();
        share.remark = spec.remark.replace("{name}", name);
        if !spec.path.is_empty() {
            share.path = spec.path.replace("{name}", name);
        }
        at = at.saturating_add(1).min(persona.shares.len());
        persona.shares.insert(at, share);
        let mut one = spec.spec.clone();
        one.config.fs_id = format!("{}-{}", one.config.fs_id, name.to_lowercase());
        if let Some(files) = &mut one.world {
            files.roots = root_of(&ctx.persona.persona, tree.id.as_str())
                .map(|r| vec![r])
                .ok_or_else(|| format!("no content root of the persona names tree {}", tree.id))?;
        }
        out.push((name.to_owned(), one));
    }
    Ok(out)
}

/// The content root of `persona` that names tree `id` (or all trees).
fn root_of(persona: &rsh_core::persona::Persona, id: &str) -> Option<String> {
    let ends = |source: &str, entity: &str| source.ends_with(&format!("/file_trees/{entity}"));
    persona
        .content_roots
        .iter()
        .find(|r| ends(&r.source, id))
        .or_else(|| persona.content_roots.iter().find(|r| ends(&r.source, "*")))
        .map(|r| r.name.clone())
}

impl SmbInstance {
    /// Builds the instance for one surface. A missing or invalid document is an error naming
    /// it; nothing falls back to a default.
    pub fn build(ctx: &DecoyContext<'_>) -> Result<Self, String> {
        let mut warnings = Vec::new();
        let profile = ctx.binding.profile.name();
        let desc: SmbDescriptor = load_descriptor(ctx, DESCRIPTOR_KIND, profile)?;
        let persona: SmbPersona = load_descriptor(ctx, PERSONA_KIND, &desc.persona)?;
        persona
            .validate()
            .map_err(|e| format!("SMB persona {}: {e}", desc.persona))?;
        let auth = Arc::new(ctx.auth.clone());
        // SMB runs over plain TCP: its channel has no TLS bindings to check (the NTLM
        // engine reports them as not checked).
        let ntlm = ntlm_factory(ctx, &desc.ntlm_persona, auth.clone(), None)?;

        // Shares made from the world's share trees join the persona's own.
        let mut persona = persona;
        let world_shares = match &desc.world_shares {
            Some(spec) => add_world_shares(ctx, spec, &mut persona, &desc)
                .map_err(|e| format!("SMB descriptor {profile}: world_shares: {e}"))?,
            None => Vec::new(),
        };
        if !world_shares.is_empty() {
            persona.validate().map_err(|e| {
                format!("SMB persona {} with the world's shares: {e}", desc.persona)
            })?;
        }

        // Every disk share a session can reach has a filesystem, and every filesystem is a
        // disk share of the persona.
        for name in desc.shares.keys() {
            let known = persona
                .shares
                .iter()
                .any(|s| s.kind == ShareKind::Disk && s.name.eq_ignore_ascii_case(name));
            if !known {
                return Err(format!(
                    "SMB descriptor {profile}: share {name} is not a disk share of persona {}",
                    desc.persona
                ));
            }
        }
        let router = Arc::new(Router::default());
        let mut shares: Shares = BTreeMap::new();
        let mut view: Option<DecoyWorld> = None;
        let mut world_warnings = Vec::new();
        // `owner`: a home share holds only that account's home trees of the world.
        let mut build = |name: &str, spec: &ShareSpec, owner: Option<&str>| {
            let text = ctx
                .catalog
                .descriptor(MANIFEST_KIND, &spec.manifest)
                .map_err(|e| e.to_string())?;
            let mut manifest =
                Manifest::from_yaml(&text).map_err(|e| format!("share {name}: manifest: {e}"))?;
            let mut spec = spec.clone();
            let mut blobs: Option<Arc<dyn BlobStore>> = None;
            if let Some(world) = spec.world.clone() {
                if view.is_none() {
                    view = Some(DecoyWorld::open(&ctx.persona.persona, ctx.catalog)?);
                }
                if let Some(view) = &view {
                    let merged = files::merge(
                        view,
                        &world,
                        &[Collection::FileTrees, Collection::LogStreams],
                        &mut manifest,
                        owner,
                    )
                    .map_err(|e| format!("share {name}: world: {e}"))?;
                    spec.config.limits.blob_cache_bytes = spec
                        .config
                        .limits
                        .blob_cache_bytes
                        .max(merged.largest.min(MAX_WORLD_BLOB_CACHE));
                    world_warnings.extend(merged.warnings);
                    blobs = Some(merged.blobs);
                }
            }
            ShareWorld::from_manifest(
                name,
                &spec,
                manifest,
                blobs,
                desc.errors,
                ctx.shared.env.clone(),
                router.clone(),
                Some(Arc::new(StateOverlayStore::for_config(
                    ctx.shared.state.clone(),
                    &ctx.decoy.id.to_string(),
                    &spec.config,
                ))),
                persona.files.path_limits.as_ref(),
            )
        };
        for s in persona.shares.iter().filter(|s| s.kind == ShareKind::Disk) {
            let spec = world_shares
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(&s.name))
                .map(|(_, spec)| spec)
                .or_else(|| {
                    desc.shares
                        .iter()
                        .find(|(n, _)| n.eq_ignore_ascii_case(&s.name))
                        .map(|(_, spec)| spec)
                });
            let Some(spec) = spec else {
                if reachable(s) {
                    return Err(format!(
                        "SMB descriptor {profile}: disk share {} of persona {} is reachable but has no filesystem (shares.{})",
                        s.name, desc.persona, s.name
                    ));
                }
                continue;
            };
            let world = build(&s.name, spec, None)?;
            share_warnings(&s.name, spec, &world, s.writable, &mut warnings);
            shares.insert(s.name.to_uppercase(), Arc::new(world));
        }

        match (&desc.homes, &persona.homes) {
            (Some(spec), Some(homes)) => {
                let mut names: Vec<&str> = ctx
                    .persona
                    .persona
                    .accounts_for(ENGINE)
                    .map(|a| a.username.as_str())
                    .collect();
                if homes.access.anonymous.is_some() || homes.access.guest.is_some() {
                    names.push(&homes.guest_name);
                }
                if spec.world.is_some() && names.len() > MAX_WORLD_HOMES {
                    return Err(format!(
                        "SMB descriptor {profile}: homes.world builds one filesystem per account, \
                         and persona {} has {} accounts accepting smb (at most {MAX_WORLD_HOMES}): \
                         limit the services of some accounts",
                        ctx.persona.persona.persona,
                        names.len()
                    ));
                }
                for name in names {
                    // A listed share of the same name wins, as in the engine.
                    let key = name.to_uppercase();
                    if shares.contains_key(&key) {
                        continue;
                    }
                    let mut spec = spec.clone();
                    spec.config.fs_id = format!("{}-{}", spec.config.fs_id, name.to_lowercase());
                    let world = build(name, &spec, Some(name))?;
                    share_warnings(name, &spec, &world, homes.writable, &mut warnings);
                    shares.insert(key, Arc::new(world));
                }
            }
            (Some(_), None) => {
                return Err(format!(
                    "SMB descriptor {profile}: homes given but persona {} has no home shares",
                    desc.persona
                ));
            }
            (None, Some(_)) => warnings.push(format!(
                "SMB persona {} has home shares but the descriptor gives them no filesystem (homes): connecting one fails",
                desc.persona
            )),
            (None, None) => {}
        }
        world_warnings.sort();
        world_warnings.dedup();
        warnings.append(&mut world_warnings);

        let s = &persona.session;
        if !any_account_for(ctx, ENGINE) && !s.allow_anonymous && !s.guest_fallback {
            warnings.push(
                "no persona account accepts smb and the persona allows neither anonymous nor guest sessions: no session gets in".into(),
            );
        }
        let host = &ctx.persona.persona.host;
        let netbios = &persona.identity.netbios_name;
        let first_label = host
            .hostname
            .split('.')
            .next()
            .unwrap_or(&host.hostname)
            .to_owned();
        if !first_label.eq_ignore_ascii_case(netbios) {
            warnings.push(format!(
                "SMB persona NetBIOS name {netbios} is not the decoy persona's host name {}",
                host.hostname
            ));
        }
        let profile_ref = ctx.binding.profile.to_string();
        let shared = !shares.is_empty()
            && shares
                .values()
                .all(|w| w.vfs().config().world_mode == rsh_vfs::WorldMode::Shared);
        let deep = if shares.values().any(|w| w.is_deep()) {
            Some(deep::runtime()?)
        } else {
            None
        };
        Ok(Self {
            deep,
            scopes: Scopes::new(shared),
            persona: Arc::new(persona),
            ntlm,
            deps: TelemetryDeps {
                auth,
                shares: Arc::new(shares),
                honeytokens: ctx.shared.honeytokens.clone(),
                profile: profile_ref.clone(),
                limits: desc.limits,
            },
            profile: profile_ref,
            router,
            warnings,
        })
    }

    async fn serve_session(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> SessionEnd {
        let session = ctx.conn.session_id.clone();
        let actor_id = ctx
            .actor
            .clone()
            .unwrap_or_else(|| format!("session:{session}"));
        let actor = Actor::new(actor_id).with_session(session.clone());
        let hits = Arc::new(TokenHits::default());
        let (bridge, rx) = crate::shared::windows::Bridge::new(
            ctx.emitter.clone(),
            self.deps.limits.event_queue,
            QUEUE,
        );
        let sink = bridge.clone();
        self.router
            .join(&session, Arc::new(move |a| sink.push(Work::Path(a))));
        let open_files = Arc::new(OpenFiles::default());
        let telemetry = Telemetry::new(
            ctx.clone(),
            self.deps.clone(),
            actor.clone(),
            hits.clone(),
            open_files.clone(),
        );
        let task = tokio::spawn(telemetry.run(rx));
        let handler = Arc::new(SessionHandler {
            ntlm: self.ntlm.clone(),
            shares: self.deps.shares.clone(),
            actor: actor.clone(),
            hits,
            bridge: bridge.clone(),
            open_files: open_files.clone(),
            scope: self.scopes.of(&actor.id),
        });
        let engine = rsh_proto_smb::serve_connection(
            io,
            ctx.emitter.conn(),
            self.persona.clone(),
            handler as Arc<dyn SmbHandler>,
            ctx.env.clone(),
        );
        let result = tokio::select! {
            biased;
            () = ctx.cancel.cancelled() => None,
            r = engine => Some(r),
        };
        self.router.leave(&session);
        bridge.close();
        let telemetry = task.await.ok();
        // Opens the engine never reported closed (connection lost, cancelled, a queue full):
        // their handles are closed before the overlay is saved.
        for (share, handle) in open_files.drain() {
            if let Some(world) = self.deps.shares.get(&share)
                && let Err(e) = world.vfs().close(&actor, &handle).await
            {
                tracing::debug!(share = %world.name, error = %e, "share handle close");
            }
        }
        for world in self.deps.shares.values() {
            if let Err(e) = crate::shared::overlay::end_session(world.vfs(), &actor).await {
                tracing::debug!(share = %world.name, error = %e, "share session end");
            }
        }
        match result {
            Some(Ok(summary)) => {
                if let Some(mut t) = telemetry {
                    t.summary(&summary).await;
                }
                if ctx.cancel.is_cancelled() {
                    SessionEnd::reason("cancelled")
                } else {
                    SessionEnd::reason(label(&summary.end))
                }
            }
            Some(Err(e)) => {
                tracing::warn!(error = %e, "SMB engine refused the session");
                SessionEnd::reason("engine_error")
            }
            None => SessionEnd::reason("cancelled"),
        }
    }
}

impl ServiceInstance for SmbInstance {
    fn profile(&self) -> Option<String> {
        Some(self.profile.clone())
    }

    fn warnings(&self) -> Vec<String> {
        self.warnings.clone()
    }

    fn serve(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> BoxFuture<'static, SessionEnd> {
        let Some(runtime) = self.deep else {
            return Box::pin(self.serve_session(io, ctx));
        };
        let session = tracing::Instrument::in_current_span(self.serve_session(io, ctx));
        Box::pin(async move {
            deep::run(runtime, session)
                .await
                .unwrap_or_else(|| SessionEnd::reason("cancelled"))
        })
    }
}

impl Drop for SmbInstance {
    fn drop(&mut self) {
        // The actors' trees go with the shares: freeing a deep one takes a deep stack.
        if self.deep.is_some() {
            deep::free(std::mem::take(&mut self.deps.shares));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::windows::parse_descriptor;

    fn fixture(name: &str) -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/svc-windows")
            .join(name);
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    #[test]
    fn claims_its_protocols_over_tcp() {
        let s = service();
        assert_eq!(s.name(), "smb");
        assert_eq!(s.protocols(), &["smb", "netbios-ssn"]);
        assert_eq!(s.transports(), &[Transport::Tcp]);
    }

    #[test]
    fn fixture_persona_shares_all_have_a_filesystem() {
        let persona: SmbPersona = parse_descriptor(&fixture("illustrative-smb-persona-a.yaml"))
            .unwrap_or_else(|e| panic!("{e}"));
        persona.validate().unwrap_or_else(|e| panic!("{e}"));
        let d: SmbDescriptor = parse_descriptor(&fixture("illustrative-smb-service.yaml"))
            .unwrap_or_else(|e| panic!("{e}"));
        let reachable_disks = persona
            .shares
            .iter()
            .filter(|s| s.kind == ShareKind::Disk && reachable(s));
        for share in reachable_disks {
            assert!(
                d.shares.keys().any(|k| k.eq_ignore_ascii_case(&share.name)),
                "{} has no filesystem",
                share.name
            );
        }
    }
}
