//! Campaign templates ("ten FortiGate personas across three regions for 30 days", docs/05
//! §2.9): written through the API or declared with the infrastructure (port
//! `Repository<CampaignTemplate>`), and instantiated into decoys. A template deploys nothing by
//! itself: the two-person rule for internet exposure applies to what `apply` creates, whoever
//! wrote the template.
//!
//! An internet-facing template yields drafts with a `lab` exposure and one two-person
//! `decoy.exposure` request to file per decoy (the existing approval rule); other templates
//! may deploy at once, through the checked, audited and signed publication path.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::LazyLock;

use axum::response::{IntoResponse, Response};
use http::StatusCode;
use rsh_core::fleet::{
    Decoy, EgressPolicy, LifecycleState, NodeState, ProfileBinding, Sensor, Surface,
    TwinQualificationPolicy,
};
use rsh_core::persona::Persona;
use rsh_core::vocab::ExposureClass;
use rsh_core::{CampaignId, DecoyId, PersonaId, ProfileRef};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::model::{ProfileVersion, ReleaseChannel};
use super::state::{self, PublicationSummary};
use super::{approval_required, exposure, mirror};
use crate::app::{ApiJson, ApiPath, Ctx, ListReq, tagged};
use crate::audit::AuditEvent;
use crate::authz::approvals::ApprovalKind;
use crate::error::{ApiError, ErrorCode, FieldProblem, Location};
use crate::etag::{IfMatch, RecordMeta, etag};
use crate::list::FieldSet;
use crate::modules::profiles::check_packs;
use crate::modules::shared::{Resource, Stored, View, repo_of, repo_source};
use crate::store::{Repository, Versioned};

const SCAN: usize = 100_000;
/// Most decoys one application creates.
pub const MAX_DECOYS: u64 = 1000;
/// Most addresses per decoy.
pub const MAX_ADDRESSES_PER_DECOY: u32 = 16;
/// Most placements of one template.
const MAX_PLACEMENTS: usize = 64;
/// Longest decoy name prefix.
const MAX_PREFIX: usize = 48;
const KIND: &str = "campaign_template";

/// Where a template places decoys.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TemplatePlacement {
    /// Sensor group owning the addresses.
    pub sensor_group: String,
    /// Decoys in this group.
    pub count: u32,
}

fn one() -> u32 {
    1
}

/// A campaign template.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CampaignTemplate {
    /// Name (key; 1–64 characters of letters, digits, `.`, `_`, `-`).
    pub name: String,
    /// Description.
    #[serde(default)]
    pub description: String,
    /// Profile version every decoy runs.
    pub profile: ProfileRef,
    /// Surfaces of the profile.
    #[schemars(with = "Vec<mirror::Surface>")]
    pub surfaces: Vec<Surface>,
    /// Vuln packs enabled.
    #[serde(default)]
    pub vuln_packs: Vec<String>,
    /// Exposure of the decoys.
    pub exposure: ExposureClass,
    /// Placements.
    pub placements: Vec<TemplatePlacement>,
    /// Addresses per decoy (1–16, default 1).
    #[serde(default = "one")]
    pub addresses_per_decoy: u32,
    /// Intended length of the campaign in days.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_days: Option<u32>,
    /// Labels copied to every decoy.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

/// Filterable fields of templates.
pub fn template_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/name")
            .keyword("name", "/name", "Template name.")
            .sortable()
            .keyword("profile", "/profile", "Profile `name@version`.")
            .sortable()
            .enumeration(
                "exposure",
                "/exposure",
                "Exposure class.",
                crate::enum_values!(ExposureClass),
            )
            .keyword(
                "sensor_group",
                "/placements/*/sensor_group",
                "A sensor group placed in.",
            )
            .number(
                "duration_days",
                "/duration_days",
                "Campaign length in days.",
            )
            .sortable()
            .text("description", "/description", "Description.")
            .free_text("/name")
            .free_text("/description")
            .build()
    });
    &SET
}

/// Request to instantiate a template.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApplyTemplate {
    /// Personas, one per decoy in placement order: distinct, and used by no other decoy.
    pub personas: Vec<PersonaId>,
    /// Addresses per sensor group, in order (default: the free addresses the group's sensors
    /// own).
    #[serde(default)]
    pub addresses: BTreeMap<String, Vec<IpAddr>>,
    /// Packs instead of the template's.
    #[serde(default)]
    pub vuln_packs: Option<Vec<String>>,
    /// Decoy name prefix (default: the template name).
    #[serde(default)]
    pub name_prefix: Option<String>,
    /// Deploy at once (only templates that are not internet-facing, on a `canary` or `fleet`
    /// version).
    #[serde(default)]
    pub activate: bool,
    /// Why (1–1000 characters).
    pub reason: String,
}

/// A two-person request to file before a decoy can be exposed as the template intends.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ApprovalHint {
    /// Decoy.
    pub decoy: DecoyId,
    /// Approval kind (`POST /api/v1/approvals`).
    pub kind: String,
    /// Change to request.
    pub change: Value,
}

/// Outcome of `applyCampaignTemplate`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct AppliedCampaign {
    /// Campaign (label `rsh.campaign` on every decoy).
    pub campaign: CampaignId,
    /// Template.
    pub template: String,
    /// Decoys created.
    #[schemars(with = "Vec<View<mirror::Decoy>>")]
    pub decoys: Vec<View<Decoy>>,
    /// Requests to file before the decoys get the template's exposure.
    pub approvals_needed: Vec<ApprovalHint>,
    /// Channel of the profile version.
    pub profile_channel: ReleaseChannel,
    /// Publication carrying the decoys (when activated).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publication: Option<PublicationSummary>,
    /// Why the publication failed after the decoys were recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publication_error: Option<String>,
}

fn templates(ctx: &Ctx) -> Result<std::sync::Arc<dyn Repository<CampaignTemplate>>, ApiError> {
    ctx.port::<dyn Repository<CampaignTemplate>>()
}

/// `GET /api/v1/fleet/templates`.
pub async fn list(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let repo = templates(&ctx)?;
    ctx.list(req, repo_source(repo, |_, v| v.value)).await
}

fn template_problems(t: &CampaignTemplate) -> Option<String> {
    if t.placements.is_empty() || t.placements.len() > MAX_PLACEMENTS {
        return Some("1 to 64 placements".into());
    }
    if t.placements.iter().any(|p| p.count == 0) {
        return Some("a placement with no decoy".into());
    }
    if !(1..=MAX_ADDRESSES_PER_DECOY).contains(&t.addresses_per_decoy) {
        return Some(format!(
            "1 to {MAX_ADDRESSES_PER_DECOY} addresses per decoy"
        ));
    }
    if t.surfaces.is_empty() {
        return Some("no surface".into());
    }
    None
}

fn name_chars(p: &str) -> bool {
    p.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn prefix_ok(p: &str) -> bool {
    (1..=MAX_PREFIX).contains(&p.len()) && name_chars(p)
}

/// Refuses a template that could not be applied as written.
async fn check_template(ctx: &Ctx, t: &CampaignTemplate) -> Result<(), ApiError> {
    let bad = |field: &str, why: &str| Err(ApiError::invalid_field(field.to_owned(), why));
    // A name is a path segment: `.` and `..` would not survive as one.
    if !(1..=64).contains(&t.name.len()) || !name_chars(&t.name) || t.name.starts_with('.') {
        return bad(
            "name",
            "1–64 characters of letters, digits, `.`, `_`, `-`, not starting with `.`",
        );
    }
    if t.description.chars().count() > 4000 {
        return bad("description", "at most 4000 characters");
    }
    if t.placements.is_empty() || t.placements.len() > MAX_PLACEMENTS {
        return bad("placements", "1 to 64 placements");
    }
    let mut total = 0u64;
    for (i, p) in t.placements.iter().enumerate() {
        if p.sensor_group.trim().is_empty() || p.sensor_group.chars().count() > 64 {
            return bad(
                &format!("placements.{i}.sensor_group"),
                "1 to 64 characters",
            );
        }
        if p.count == 0 {
            return bad(&format!("placements.{i}.count"), "at least one decoy");
        }
        total = total.saturating_add(u64::from(p.count));
    }
    if total > MAX_DECOYS {
        return bad("placements", "at most 1000 decoys in all");
    }
    if !(1..=MAX_ADDRESSES_PER_DECOY).contains(&t.addresses_per_decoy) {
        return bad("addresses_per_decoy", "1 to 16");
    }
    if t.surfaces.is_empty() || t.surfaces.len() > 64 {
        return bad("surfaces", "1 to 64 surfaces");
    }
    if t.duration_days.is_some_and(|d| !(1..=3650).contains(&d)) {
        return bad("duration_days", "1 to 3650 days");
    }
    if t.labels.len() > 32 {
        return bad("labels", "at most 32 labels");
    }
    for (k, v) in &t.labels {
        // `rsh.` labels are the platform's: they say which campaign a decoy belongs to.
        if k.is_empty() || k.len() > 64 || k.starts_with("rsh.") || v.len() > 256 {
            return bad(
                "labels",
                "names of 1 to 64 bytes not starting with `rsh.`, values of at most 256",
            );
        }
    }
    let version = repo_of::<ProfileVersion>(ctx)?
        .get(&t.profile.to_string())
        .await?;
    match version.map(|v| v.value.spec.channel) {
        None => {
            return Err(ApiError::new(ErrorCode::PolicyViolation)
                .detail(format!("profile version {} is not registered", t.profile)));
        }
        Some(ReleaseChannel::Withdrawn) => {
            return Err(ApiError::new(ErrorCode::PolicyViolation)
                .detail(format!("profile version {} is withdrawn", t.profile)));
        }
        Some(_) => {}
    }
    check_packs(ctx, &t.profile, &t.vuln_packs, "vuln_packs").await
}

async fn load(ctx: &Ctx, name: &str) -> Result<Versioned<CampaignTemplate>, ApiError> {
    templates(ctx)?
        .get(name)
        .await?
        .ok_or_else(|| ApiError::not_found("campaign template"))
}

fn answer(status: StatusCode, v: &Versioned<CampaignTemplate>) -> Response {
    tagged(status, &etag(KIND, &v.value.name, v.revision), &v.value)
}

/// `GET /api/v1/fleet/templates/{id}`.
pub async fn get(ctx: Ctx, ApiPath(name): ApiPath<String>) -> Result<Response, ApiError> {
    Ok(answer(StatusCode::OK, &load(&ctx, &name).await?))
}

/// `POST /api/v1/fleet/templates`.
pub async fn create(
    ctx: Ctx,
    ApiJson(t): ApiJson<CampaignTemplate>,
) -> Result<Response, ApiError> {
    check_template(&ctx, &t).await?;
    let repo = templates(&ctx)?;
    if repo.get(&t.name).await?.is_some() {
        return Err(ApiError::new(ErrorCode::AlreadyExists).detail("a template has this name"));
    }
    let name = t.name.clone();
    ctx.audit_write(
        AuditEvent::object(KIND, &name)
            .action("fleet.template.create")
            .after(&t),
    )
    .await?;
    let v = repo.insert(&name, t).await?;
    Ok(answer(StatusCode::CREATED, &v))
}

/// `PUT /api/v1/fleet/templates/{id}`.
pub async fn replace(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(name): ApiPath<String>,
    ApiJson(t): ApiJson<CampaignTemplate>,
) -> Result<Response, ApiError> {
    let cur = load(&ctx, &name).await?;
    if_match.check(&etag(KIND, &name, cur.revision))?;
    if t.name != name {
        return Err(ApiError::invalid_field("name", "a template keeps its name"));
    }
    check_template(&ctx, &t).await?;
    ctx.audit_write(
        AuditEvent::object(KIND, &name)
            .action("fleet.template.replace")
            .before(&cur.value)
            .after(&t),
    )
    .await?;
    let v = templates(&ctx)?.update(&name, cur.revision, t).await?;
    Ok(answer(StatusCode::OK, &v))
}

/// `DELETE /api/v1/fleet/templates/{id}`. Decoys already created from it stay as they are.
pub async fn delete(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(name): ApiPath<String>,
) -> Result<Response, ApiError> {
    let cur = load(&ctx, &name).await?;
    if_match.check(&etag(KIND, &name, cur.revision))?;
    ctx.audit_write(
        AuditEvent::object(KIND, &name)
            .action("fleet.template.delete")
            .before(&cur.value),
    )
    .await?;
    templates(&ctx)?.delete(&name, cur.revision).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `POST /api/v1/fleet/templates/{id}/apply`.
pub async fn apply(
    ctx: Ctx,
    ApiPath(name): ApiPath<String>,
    ApiJson(body): ApiJson<ApplyTemplate>,
) -> Result<Response, ApiError> {
    let tpl = templates(&ctx)?
        .get(&name)
        .await?
        .ok_or_else(|| ApiError::not_found("campaign template"))?
        .value;
    if let Some(p) = template_problems(&tpl) {
        return Err(ApiError::new(ErrorCode::PolicyViolation)
            .detail(format!("the template is not usable: {p}")));
    }
    let reason = body.reason.trim();
    if reason.is_empty() || reason.chars().count() > 1000 {
        return Err(ApiError::invalid_field(
            "reason",
            "give a reason of 1 to 1000 characters",
        ));
    }
    // A template name may be longer than a prefix.
    let prefix = body
        .name_prefix
        .clone()
        .unwrap_or_else(|| tpl.name.chars().take(MAX_PREFIX).collect());
    if !prefix_ok(&prefix) {
        return Err(ApiError::invalid_field(
            "name_prefix",
            "1–48 characters of letters, digits, `.`, `_`, `-`",
        ));
    }
    let total = tpl
        .placements
        .iter()
        .try_fold(0u64, |acc, p| acc.checked_add(u64::from(p.count)))
        .filter(|t| *t <= MAX_DECOYS)
        .ok_or_else(|| {
            ApiError::new(ErrorCode::PolicyViolation)
                .detail(format!("a template creates at most {MAX_DECOYS} decoys"))
        })?;
    if u64::try_from(body.personas.len()).ok() != Some(total) {
        return Err(ApiError::invalid_field(
            "personas",
            format!("one persona per decoy: {total}"),
        ));
    }
    let internet = tpl.exposure.is_internet_facing();
    if internet && body.activate {
        return Err(approval_required(
            ApprovalKind::DecoyExposure,
            "internet exposure (apply without `activate`, then file one request per decoy)",
        ));
    }

    // Personas: distinct, existing, unused.
    let decoys = repo_of::<Decoy>(&ctx)?.scan(SCAN).await?;
    let live: Vec<&Decoy> = decoys
        .iter()
        .map(|(_, v)| &v.value.spec)
        .filter(|d| d.lifecycle != LifecycleState::Retired)
        .collect();
    let personas = repo_of::<Persona>(&ctx)?;
    let mut seen = BTreeSet::new();
    for (i, p) in body.personas.iter().enumerate() {
        let path = format!("personas.{i}");
        if !seen.insert(*p) {
            return Err(ApiError::invalid_field(
                path,
                "listed twice: every decoy needs its own persona",
            ));
        }
        if live.iter().any(|d| d.persona == *p) {
            return Err(ApiError::invalid_field(
                path,
                "another decoy uses this persona",
            ));
        }
        if personas.get(&p.to_string()).await?.is_none() {
            return Err(ApiError::invalid_field(path, "no such persona"));
        }
    }

    // Profile version and packs.
    let version = repo_of::<ProfileVersion>(&ctx)?
        .get(&tpl.profile.to_string())
        .await?
        .ok_or_else(|| {
            ApiError::new(ErrorCode::PolicyViolation).detail(format!(
                "the template's profile version {} is not registered",
                tpl.profile
            ))
        })?;
    let channel = version.value.spec.channel;
    if channel == ReleaseChannel::Withdrawn {
        return Err(ApiError::new(ErrorCode::PolicyViolation).detail(format!(
            "the template's profile version {} is withdrawn",
            tpl.profile
        )));
    }
    if body.activate && channel == ReleaseChannel::Development {
        return Err(ApiError::new(ErrorCode::PolicyViolation)
            .detail("a campaign deploys a `canary` or `fleet` version, not a `development` one"));
    }
    let packs = body
        .vuln_packs
        .clone()
        .unwrap_or_else(|| tpl.vuln_packs.clone());
    check_packs(&ctx, &tpl.profile, &packs, "vuln_packs").await?;

    // Addresses.
    let groups: BTreeSet<&str> = tpl
        .placements
        .iter()
        .map(|p| p.sensor_group.as_str())
        .collect();
    if let Some(g) = body.addresses.keys().find(|g| !groups.contains(g.as_str())) {
        return Err(ApiError::invalid_field(
            format!("addresses.{}", crate::error::clip(g, 64)),
            "no placement of the template uses this sensor group",
        ));
    }
    let used: BTreeSet<IpAddr> = live
        .iter()
        .flat_map(|d| d.addresses.iter().copied())
        .collect();
    let sensors = repo_of::<Sensor>(&ctx)?.scan(SCAN).await?;
    let mut pools: BTreeMap<&str, Vec<IpAddr>> = BTreeMap::new();
    for g in &groups {
        let owned: Vec<IpAddr> = sensors
            .iter()
            .map(|(_, v)| &v.value.spec)
            .filter(|s| s.group == *g && s.state != NodeState::Retired)
            .flat_map(|s| s.addresses.iter().copied())
            .collect();
        let pool = match body.addresses.get(*g) {
            Some(given) => {
                let mut distinct = BTreeSet::new();
                for (i, a) in given.iter().enumerate() {
                    let path = format!("addresses.{g}.{i}");
                    if !distinct.insert(*a) {
                        return Err(ApiError::invalid_field(path, "listed twice"));
                    }
                    if !owned.contains(a) {
                        return Err(ApiError::invalid_field(
                            path,
                            "no sensor of this group owns this address",
                        ));
                    }
                    if used.contains(a) {
                        return Err(ApiError::invalid_field(
                            path,
                            "another decoy uses this address",
                        ));
                    }
                }
                given.clone()
            }
            None => {
                let mut distinct = BTreeSet::new();
                owned
                    .into_iter()
                    .filter(|a| !used.contains(a) && distinct.insert(*a))
                    .collect()
            }
        };
        pools.insert(g, pool);
    }
    let per = usize::try_from(tpl.addresses_per_decoy).unwrap_or(1);
    let mut problems = Vec::new();
    for g in &groups {
        let need: u64 = tpl
            .placements
            .iter()
            .filter(|p| p.sensor_group == *g)
            .map(|p| u64::from(p.count).saturating_mul(u64::from(tpl.addresses_per_decoy)))
            .fold(0, u64::saturating_add);
        let have = pools.get(g).map(Vec::len).unwrap_or(0);
        if u64::try_from(have).unwrap_or(u64::MAX) < need {
            problems.push(FieldProblem::new(
                Location::Body,
                format!("addresses.{g}"),
                format!("sensor group `{g}` has {have} free addresses; the template needs {need}"),
            ));
        }
    }
    if !problems.is_empty() {
        return Err(ApiError::new(ErrorCode::PolicyViolation)
            .detail("not enough free addresses")
            .fields(problems));
    }

    // Decoys.
    let campaign = CampaignId::generate(ctx.env());
    let lifecycle = if body.activate {
        LifecycleState::Active
    } else {
        LifecycleState::Draft
    };
    let draft_exposure = if internet {
        ExposureClass::Lab
    } else {
        tpl.exposure
    };
    let mut labels = tpl.labels.clone();
    labels.insert("rsh.campaign".into(), campaign.to_string());
    labels.insert("rsh.template".into(), tpl.name.clone());
    let mut cursor: BTreeMap<&str, usize> = BTreeMap::new();
    let mut persona_iter = body.personas.iter();
    let mut out = Vec::new();
    let mut n = 0usize;
    for p in &tpl.placements {
        for _ in 0..p.count {
            n = n.saturating_add(1);
            let Some(persona) = persona_iter.next() else {
                return Err(ApiError::internal());
            };
            let start = cursor.get(p.sensor_group.as_str()).copied().unwrap_or(0);
            let end = start.saturating_add(per);
            let addresses = pools
                .get(p.sensor_group.as_str())
                .and_then(|pool| pool.get(start..end))
                .ok_or_else(ApiError::internal)?
                .to_vec();
            cursor.insert(p.sensor_group.as_str(), end);
            let d = Decoy {
                id: DecoyId::generate(ctx.env()),
                name: Some(format!("{prefix}-{n:03}")),
                persona: *persona,
                profiles: vec![ProfileBinding {
                    profile: tpl.profile.clone(),
                    surfaces: tpl.surfaces.clone(),
                    vuln_packs: packs.clone(),
                }],
                addresses,
                sensor_group: p.sensor_group.clone(),
                exposure: draft_exposure,
                twin_policy: TwinQualificationPolicy::default(),
                egress: EgressPolicy::default(),
                lifecycle,
                approvals: Vec::new(),
                labels: labels.clone(),
            };
            d.validate(&ctx)?;
            out.push(d);
        }
    }
    if body.activate {
        for d in &out {
            if let Some(k) = state::switch_covering(&ctx, d).await? {
                return Err(ApiError::new(ErrorCode::Conflict)
                    .detail(format!("kill switch {} covers these decoys", k.id)));
            }
        }
        exposure::ensure_publishable(&ctx, &out).await?;
    }

    // Record.
    let repo = repo_of::<Decoy>(&ctx)?;
    let mut created = Vec::with_capacity(out.len());
    let mut approvals_needed = Vec::new();
    for d in out {
        let key = d.key();
        if internet {
            approvals_needed.push(ApprovalHint {
                decoy: d.id,
                kind: ApprovalKind::DecoyExposure.as_str().to_owned(),
                change: json!({"exposure": tpl.exposure.as_str()}),
            });
        }
        let stored = Stored {
            spec: d,
            meta: RecordMeta::new(ctx.now(), &ctx.principal().id),
        };
        ctx.audit_write(
            AuditEvent::object("decoy", &key)
                .after(&stored)
                .action("fleet.campaign.apply")
                .detail(json!({
                    "campaign": campaign.to_string(),
                    "template": tpl.name,
                    "reason": crate::error::clip(reason, 1000),
                })),
        )
        .await?;
        let v = repo.insert(&key, stored).await?;
        created.push(View::of("decoy", &key, &v));
    }
    let (publication, publication_error) = if body.activate {
        exposure::publish(&ctx).await
    } else {
        (None, None)
    };
    let applied = AppliedCampaign {
        campaign,
        template: tpl.name.clone(),
        decoys: created,
        approvals_needed,
        profile_channel: channel,
        publication,
        publication_error,
    };
    Ok((StatusCode::CREATED, axum::Json(applied)).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn template() -> CampaignTemplate {
        serde_json::from_value(json!({
            "name": "t", "profile": "example-portal@1.0.0",
            "surfaces": [{"port": 443, "protocol": "https"}], "exposure": "internal",
            "placements": [{"sensor_group": "eu", "count": 2}]
        }))
        .unwrap()
    }

    #[test]
    fn template_checks() {
        let t = template();
        assert_eq!(t.addresses_per_decoy, 1, "default");
        assert!(template_problems(&t).is_none());
        let mut bad = t.clone();
        bad.placements.clear();
        assert!(template_problems(&bad).is_some());
        let mut bad = t.clone();
        bad.placements[0].count = 0;
        assert!(template_problems(&bad).is_some());
        let mut bad = t.clone();
        bad.addresses_per_decoy = MAX_ADDRESSES_PER_DECOY + 1;
        assert!(template_problems(&bad).is_some());
        let mut bad = t;
        bad.surfaces.clear();
        assert!(template_problems(&bad).is_some());
        assert!(
            serde_json::from_value::<CampaignTemplate>(json!({"name": "t", "extra": 1})).is_err()
        );
    }

    #[test]
    fn prefixes() {
        assert!(prefix_ok("q1-edge"));
        assert!(!prefix_ok(""));
        assert!(!prefix_ok("with space"));
        assert!(!prefix_ok(&"a".repeat(49)));
    }
}
