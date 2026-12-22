//! Decoy changes that reach nodes: each one is checked against the world rules and the
//! desired-state validation before anything is written, recorded, and then carried to the
//! nodes by a new signed desired state ([`super::state::publish`]); there is no other path.
//! Rotation lives here too.

use std::collections::BTreeSet;
use std::net::IpAddr;

use axum::response::Response;
use http::StatusCode;
use ipnet::IpNet;
use rsh_core::PersonaId;
use rsh_core::fleet::{Decoy, DesiredState, LifecycleState};
use rsh_core::persona::Persona;
use rsh_core::vocab::ExposureClass;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::approval_required;
use super::holds::Holds;
use super::mirror;
use super::ranges;
use super::state::{self, PublicationSummary};
use crate::app::{ApiJson, ApiPath, Ctx, tagged};
use crate::audit::AuditEvent;
use crate::authz::approvals::ApprovalKind;
use crate::error::{ApiError, ErrorCode, FieldProblem, Location};
use crate::etag::{IfMatch, etag};
use crate::modules::shared::{Stored, View, load, repo_of};
use crate::modules::world;
use crate::store::Versioned;

/// A decoy change and the publication that carries it to the nodes.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct DecoyChange {
    /// The decoy after the change.
    #[schemars(with = "View<mirror::Decoy>")]
    pub decoy: View<Decoy>,
    /// The signed desired state carrying the change (absent when the decoy is neither before
    /// nor after the change in the desired state: `draft` and `retired` decoys are not).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publication: Option<PublicationSummary>,
    /// Why the publication failed after the change was recorded. It is tried again at a
    /// node's next pull, and `publishDesiredState` does it at once.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publication_error: Option<String>,
}

/// A decoy after a write of its record, and the publication that carries it to the nodes.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct DecoyWritten {
    /// The decoy.
    #[serde(flatten)]
    #[schemars(with = "View<mirror::Decoy>")]
    pub decoy: View<Decoy>,
    /// The signed desired state carrying the change (absent when the decoy is neither before
    /// nor after it in the desired state).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publication: Option<PublicationSummary>,
    /// Why the publication failed: nodes do not have the change yet. It is tried again at a
    /// node's next pull; a kill switch reaches them without it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publication_error: Option<String>,
}

/// Whether `new` runs a profile, serves a surface or enables a vulnerability pack that `old`
/// did not.
pub fn offers_more(old: &Decoy, new: &Decoy) -> bool {
    new.profiles.iter().any(|b| {
        let Some(was) = old.profiles.iter().find(|w| w.profile == b.profile) else {
            return true;
        };
        b.vuln_packs.iter().any(|p| !was.vuln_packs.contains(p))
            || b.surfaces.iter().any(|s| {
                !was.surfaces.iter().any(|w| {
                    w.port == s.port && w.transport == s.transport && w.protocol == s.protocol
                })
            })
    })
}

/// Whether the change from `old` to `new` needs the two persons of `decoy.exposure`: the
/// result is internet-facing (by its class, or by an address outside the internal ones:
/// [`Decoy::is_internet_facing`]), and the change makes it so or widens it (a further address,
/// profile, surface or vulnerability pack, or another sensor group). Taking something away,
/// or leaving the internet, needs one person.
pub fn needs_exposure_approval(old: &Decoy, new: &Decoy, internal: &[IpNet]) -> bool {
    new.is_internet_facing(internal)
        && ((new.exposure != old.exposure && new.exposure.is_internet_facing())
            || !old.is_internet_facing(internal)
            || new.addresses.iter().any(|a| !old.addresses.contains(a))
            || new.sensor_group != old.sensor_group
            || offers_more(old, new))
}

/// True when the desired state carries a decoy in state `l`.
pub fn deployed(l: LifecycleState) -> bool {
    !matches!(l, LifecycleState::Draft | LifecycleState::Retired)
}

/// Refuses with `policy_violation` when the world claimed by the persona of any deployed decoy
/// of `decoys` has an error-level finding (each persona and world is read once).
pub async fn ensure_worlds(ctx: &Ctx, decoys: &[Decoy]) -> Result<(), ApiError> {
    let ids: BTreeSet<String> = decoys
        .iter()
        .filter(|d| deployed(d.lifecycle))
        .map(|d| d.persona.to_string())
        .collect();
    let repo = repo_of::<Persona>(ctx)?;
    let mut personas: Vec<Persona> = Vec::with_capacity(ids.len());
    for id in ids {
        let p = repo
            .get(&id)
            .await?
            .ok_or_else(|| ApiError::invalid_field("persona", "no such persona"))?;
        personas.push(p.value.spec);
    }
    let refs: Vec<&Persona> = personas.iter().collect();
    world::ensure_deployable(ctx, &refs).await
}

/// Refuses with `policy_violation` when `decoys` (replacing their namesakes, or added) would
/// not validate, or would newly break something else; checks the world of each deployed
/// decoy's persona. What was already wrong elsewhere blocks nothing: a publication leaves it
/// out.
pub async fn ensure_publishable(ctx: &Ctx, decoys: &[Decoy]) -> Result<(), ApiError> {
    ensure_worlds(ctx, decoys).await?;
    let mut s = state::assemble(ctx).await?;
    let now = ctx.now();
    let wrong = |s: &DesiredState| {
        state::findings(s, now)
            .into_iter()
            .map(|f| (state::object_of(s, &f.path), f))
            .collect::<Vec<_>>()
    };
    let before: Vec<_> = wrong(&s).into_iter().map(|(o, f)| (o, f.code)).collect();
    let ids: BTreeSet<String> = decoys.iter().map(|d| d.id.to_string()).collect();
    s.decoys.retain(|d| !ids.contains(&d.id.to_string()));
    s.decoys
        .extend(decoys.iter().filter(|d| deployed(d.lifecycle)).cloned());
    let changed: BTreeSet<String> = ids.iter().map(|id| format!("decoy:{id}")).collect();
    let issues: Vec<_> = wrong(&s)
        .into_iter()
        .filter(|(o, f)| {
            o.as_ref().is_some_and(|o| changed.contains(o))
                || !before.contains(&(o.clone(), f.code))
        })
        .map(|(_, f)| f)
        .collect();
    if issues.is_empty() {
        return Ok(());
    }
    Err(ApiError::new(ErrorCode::PolicyViolation)
        .detail("the desired state would not validate after this change; nothing was changed")
        .fields(issues.into_iter().take(200).map(|i| {
            FieldProblem::new(
                Location::Body,
                i.path,
                format!("{}: {}", i.code.as_str(), i.message),
            )
        })))
}

/// Publishes a new signed desired state; the error is reported, not raised (the change it
/// carries is already recorded).
pub async fn publish(ctx: &Ctx) -> (Option<PublicationSummary>, Option<String>) {
    match state::publish(ctx).await {
        Ok(p) => (Some(PublicationSummary::of(&p)), None),
        Err(e) => {
            tracing::warn!(error = %e, "publication after a decoy change failed");
            (None, Some(e.to_string()))
        }
    }
}

/// Checks, audits, writes and publishes a change of one decoy (compare-and-swap on
/// `cur.revision`).
pub async fn commit(
    ctx: &Ctx,
    key: &str,
    cur: &Versioned<Stored<Decoy>>,
    spec: Decoy,
    action: &str,
    detail: Value,
) -> Result<DecoyChange, ApiError> {
    // Rotation has its own rule for addresses and groups; nothing else written through here
    // may add to what an internet-facing decoy offers.
    let old = &cur.value.spec;
    if spec.is_internet_facing(&ranges::internal_ranges(ctx).await?) && offers_more(old, &spec) {
        return Err(approval_required(
            ApprovalKind::DecoyExposure,
            "more on an internet-facing decoy",
        ));
    }
    let reaches_nodes = deployed(cur.value.spec.lifecycle) || deployed(spec.lifecycle);
    if reaches_nodes {
        ensure_publishable(ctx, std::slice::from_ref(&spec)).await?;
    }
    // No engage runs between the check and the write.
    let locks = ctx.port::<state::FleetLocks>()?;
    let ordered = locks.switches.lock().await;
    Holds::load(ctx).await?.check_decoy(Some(old), &spec)?;
    let mut next = cur.value.clone();
    next.spec = spec;
    next.meta.touch(ctx.now(), &ctx.principal().id);
    ctx.audit_write(
        AuditEvent::object("decoy", key)
            .before(&cur.value)
            .after(&next)
            .action(action)
            .detail(detail),
    )
    .await?;
    let v = repo_of::<Decoy>(ctx)?
        .update(key, cur.revision, next)
        .await?;
    drop(ordered);
    let (publication, mut publication_error) = if reaches_nodes {
        publish(ctx).await
    } else {
        (None, None)
    };
    if publication_error.is_none() {
        publication_error = publication.as_ref().and_then(|p| p.why_left_out(key));
    }
    Ok(DecoyChange {
        decoy: View::of("decoy", key, &v),
        publication,
        publication_error,
    })
}

// ---------------------------------------------------------------------------------------------
// Rotation

/// Request to rotate a decoy to new addresses and a new persona.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RotateDecoy {
    /// New addresses: 1–256, distinct, none of the current ones. An internet-facing decoy
    /// rotates to at most as many addresses as it has.
    pub addresses: Vec<IpAddr>,
    /// New persona (must differ from the current one: a burned identity follows the decoy).
    pub persona: PersonaId,
    /// Sensor group owning the new addresses (default: unchanged).
    #[serde(default)]
    pub sensor_group: Option<String>,
    /// New exposure class (default: unchanged). Widening to an internet-facing class goes
    /// through the two-person `decoy.exposure` request instead.
    #[serde(default)]
    pub exposure: Option<ExposureClass>,
    /// Why (1–1000 characters).
    pub reason: String,
}

/// Where the decoy was before a rotation.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PreviousPlacement {
    /// Addresses.
    pub addresses: Vec<IpAddr>,
    /// Persona.
    pub persona: PersonaId,
    /// Sensor group.
    pub sensor_group: String,
    /// Exposure.
    pub exposure: ExposureClass,
    /// Lifecycle state.
    pub lifecycle: LifecycleState,
}

/// Outcome of a rotation.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct DecoyRotation {
    /// The change and its publication.
    #[serde(flatten)]
    pub change: DecoyChange,
    /// Where the decoy was.
    pub previous: PreviousPlacement,
}

/// Lifecycle states a decoy can be rotated from.
fn rotatable(l: LifecycleState) -> bool {
    matches!(
        l,
        LifecycleState::Active
            | LifecycleState::Burned
            | LifecycleState::Paused
            | LifecycleState::Rotating
    )
}

/// `POST /api/v1/decoys/{id}/rotate`.
pub async fn rotate(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(key): ApiPath<String>,
    ApiJson(body): ApiJson<RotateDecoy>,
) -> Result<Response, ApiError> {
    let cur = load::<Decoy>(&ctx, &key).await?;
    if_match.check(&etag("decoy", &key, cur.revision))?;
    let old = &cur.value.spec;
    if !rotatable(old.lifecycle) {
        return Err(ApiError::new(ErrorCode::PolicyViolation).detail(format!(
            "a `{}` decoy cannot be rotated (active, burned, paused or rotating only)",
            old.lifecycle.as_str()
        )));
    }
    let reason = body.reason.trim();
    if reason.is_empty() || reason.chars().count() > 1000 {
        return Err(ApiError::invalid_field(
            "reason",
            "give a reason of 1 to 1000 characters",
        ));
    }
    let mut problems = Vec::new();
    if body.addresses.is_empty() || body.addresses.len() > 256 {
        problems.push(FieldProblem::new(
            Location::Body,
            "addresses",
            "1 to 256 addresses",
        ));
    }
    let mut seen = BTreeSet::new();
    for (i, a) in body.addresses.iter().enumerate() {
        if !seen.insert(*a) {
            problems.push(FieldProblem::new(
                Location::Body,
                format!("addresses.{i}"),
                "listed twice",
            ));
        } else if old.addresses.contains(a) {
            problems.push(FieldProblem::new(
                Location::Body,
                format!("addresses.{i}"),
                "a current address: rotation moves the decoy away from every current address",
            ));
        }
        if problems.len() >= 50 {
            break;
        }
    }
    if body.persona == old.persona {
        problems.push(FieldProblem::new(
            Location::Body,
            "persona",
            "rotation needs a new persona",
        ));
    }
    if let Some(g) = &body.sensor_group
        && (g.is_empty() || g.len() > 64)
    {
        problems.push(FieldProblem::new(
            Location::Body,
            "sensor_group",
            "1 to 64 characters",
        ));
    }
    if !problems.is_empty() {
        return Err(ApiError::new(ErrorCode::ValidationFailed).fields(problems));
    }
    let exposure = body.exposure.unwrap_or(old.exposure);
    if exposure != old.exposure && exposure.is_internet_facing() {
        return Err(approval_required(
            ApprovalKind::DecoyExposure,
            "internet exposure",
        ));
    }
    let mut next = old.clone();
    next.addresses = body.addresses.clone();
    next.persona = body.persona;
    if let Some(g) = &body.sensor_group {
        next.sensor_group = g.clone();
    }
    next.exposure = exposure;
    let internal = ranges::internal_ranges(&ctx).await?;
    if next.is_internet_facing(&internal) {
        if !old.is_internet_facing(&internal) {
            return Err(approval_required(
                ApprovalKind::DecoyExposure,
                "moving a decoy to an address that is not internal",
            ));
        }
        if next.sensor_group != old.sensor_group {
            return Err(approval_required(
                ApprovalKind::DecoyExposure,
                "another sensor group for an internet-facing decoy",
            ));
        }
        if next.addresses.len() > old.addresses.len() {
            return Err(ApiError::new(ErrorCode::PolicyViolation).detail(
                "an internet-facing decoy rotates to at most as many addresses as it has: \
                 more addresses widen its exposure",
            ));
        }
    }
    if repo_of::<Persona>(&ctx)?
        .get(&body.persona.to_string())
        .await?
        .is_none()
    {
        return Err(ApiError::invalid_field("persona", "no such persona"));
    }
    next.lifecycle = if old.lifecycle == LifecycleState::Paused {
        LifecycleState::Paused
    } else {
        LifecycleState::Rotating
    };
    if next.lifecycle.is_exposed()
        && let Some(k) = state::switch_covering(&ctx, &next).await?
    {
        return Err(ApiError::new(ErrorCode::Conflict)
            .detail(format!("kill switch {} covers this decoy", k.id)));
    }
    let previous = PreviousPlacement {
        addresses: old.addresses.clone(),
        persona: old.persona,
        sensor_group: old.sensor_group.clone(),
        exposure: old.exposure,
        lifecycle: old.lifecycle,
    };
    let detail = json!({
        "reason": crate::error::clip(reason, 1000),
        "from": {"addresses": previous.addresses.len(), "persona": previous.persona.to_string(),
                 "sensor_group": previous.sensor_group, "lifecycle": previous.lifecycle.as_str()},
        "to": {"addresses": next.addresses.len(), "persona": next.persona.to_string(),
               "sensor_group": next.sensor_group, "lifecycle": next.lifecycle.as_str()},
    });
    let change = commit(&ctx, &key, &cur, next, "fleet.decoy.rotate", detail).await?;
    let tag = change.decoy.meta.etag.clone();
    Ok(tagged(
        StatusCode::OK,
        &tag,
        &DecoyRotation { change, previous },
    ))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn decoy(exposure: &str, group: &str, addresses: &[&str], bindings: Value) -> Decoy {
        serde_json::from_value(json!({
            "id": "dcy_01h455vb4pex5vsknk084sn02q", "persona": "prs_01h455vb4pex5vsknk084sn02q",
            "profiles": bindings, "addresses": addresses, "sensor_group": group,
            "exposure": exposure, "lifecycle": "active",
        }))
        .unwrap()
    }

    fn binding(packs: &[&str], ports: &[u16]) -> Value {
        let surfaces: Vec<Value> = ports
            .iter()
            .map(|p| json!({"port": p, "protocol": "https"}))
            .collect();
        json!([{"profile": "example-edge@1.0.0", "surfaces": surfaces, "vuln_packs": packs}])
    }

    #[test]
    fn widening_an_internet_facing_decoy_needs_two_persons() {
        let one = ["198.51.100.10"];
        let two = ["198.51.100.10", "198.51.100.11"];
        let wide = || binding(&["a"], &[443, 8443]);
        let base = decoy("external_unattributed", "eu", &one, binding(&[], &[443]));
        let with = |exposure: &str, group: &str, addresses: &[&str], b: Value| {
            needs_exposure_approval(&base, &decoy(exposure, group, addresses, b), &[])
        };
        let e = "external_unattributed";
        assert!(!with(e, "eu", &one, binding(&[], &[443])), "unchanged");
        assert!(with(e, "eu", &two, binding(&[], &[443])), "address");
        assert!(
            with(e, "eu", &["198.51.100.11"], binding(&[], &[443])),
            "moved"
        );
        assert!(with(e, "us", &one, binding(&[], &[443])), "group");
        assert!(with(e, "eu", &one, binding(&[], &[443, 8443])), "surface");
        assert!(with(e, "eu", &one, binding(&["a"], &[443])), "pack");
        assert!(
            with(
                e,
                "eu",
                &one,
                json!([{"profile": "other@1.0.0", "surfaces": [{"port": 443, "protocol": "https"}]}])
            ),
            "profile"
        );
        assert!(
            with("external_branded", "eu", &one, binding(&[], &[443])),
            "class"
        );
        // Leaving the internet, and taking things away, is one person's.
        assert!(!with("internal", "us", &two, wide()), "leaves the internet");
        let broad = decoy(e, "eu", &two, wide());
        assert!(!needs_exposure_approval(&broad, &base, &[]), "narrower");
        let inside = decoy("internal", "eu", &one, binding(&[], &[443]));
        assert!(!needs_exposure_approval(
            &inside,
            &decoy("internal", "us", &two, wide()),
            &[]
        ));
        assert!(
            needs_exposure_approval(&inside, &base, &[]),
            "becomes internet-facing"
        );
        // A public address is internet-facing whatever the class says.
        let public = decoy("internal", "eu", &["8.8.8.8"], binding(&[], &[443]));
        assert!(
            needs_exposure_approval(&inside, &public, &[]),
            "public address"
        );
        let ours = ["8.8.8.0/24".parse().unwrap()];
        assert!(
            !needs_exposure_approval(&inside, &public, &ours),
            "our own range"
        );
    }
}
