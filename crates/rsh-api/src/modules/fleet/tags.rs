//! Findings that a decoy is publicly tagged as a honeypot (docs/03 §12: a honeypot tag triggers
//! rotation). An analyst records what they saw, or an import brings what a tool saw elsewhere;
//! the platform looks nothing up itself, so no address of a decoy leaves it this way.
//!
//! A finding is about addresses. It stands while the decoy still has one of them and nobody
//! cleared it: rotating the decoy to new addresses ends it, and it stays listed.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};

use axum::Json;
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use rsh_core::fleet::{Decoy, LifecycleState};
use rsh_core::ids::{Id, IdKind};
use rsh_core::{DecoyId, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::app::{ApiJson, ApiPath, Ctx, ListReq};
use crate::audit::AuditEvent;
use crate::error::{ApiError, ErrorCode};
use crate::list::FieldSet;
use crate::macros::api_enum;
use crate::modules::shared::{repo_of, repo_source};
use crate::store::{MemoryRepository, Repository, Versioned};

/// Kind of [`HoneypotTagId`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HoneypotTagKind {}

impl IdKind for HoneypotTagKind {
    const PREFIX: &'static str = "hpt";
    const NAME: &'static str = "HoneypotTag";
}

/// Identifier of a finding (`hpt_`).
pub type HoneypotTagId = Id<HoneypotTagKind>;

/// Most findings one import carries.
pub const MAX_IMPORT: usize = 1000;
/// Most findings read.
const SCAN: usize = 100_000;
/// Longest source and tag, characters.
const MAX_WORD: usize = 100;
/// Longest reference, characters.
const MAX_REFERENCE: usize = 500;
/// Longest note, characters.
const MAX_NOTE: usize = 2000;
/// How far ahead of the clock an observation may be dated: another clock, not a plan.
const MAX_AHEAD_SECONDS: i64 = 86_400;

api_enum! {
    /// Who brought a finding.
    pub enum TagOrigin {
        /// A person recorded it for one decoy.
        Analyst => "analyst",
        /// An import of findings by address.
        Import => "import",
    }
}

/// One finding: who calls which addresses of a decoy a honeypot, and since when.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HoneypotTag {
    /// Identifier.
    pub id: HoneypotTagId,
    /// Decoy.
    pub decoy: DecoyId,
    /// The tagged addresses.
    pub addresses: Vec<IpAddr>,
    /// Who says so (a search engine, a report, a person).
    pub source: String,
    /// What they call it (`honeypot`, a tag of theirs).
    pub tag: String,
    /// When it was last seen said.
    pub observed_at: Timestamp,
    /// When it was first seen said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_observed_at: Option<Timestamp>,
    /// Where it can be read. Kept as given; never fetched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// A note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// How it got here.
    pub origin: TagOrigin,
    /// When it was first recorded.
    pub recorded_at: Timestamp,
    /// By whom.
    pub recorded_by: String,
    /// When it was judged wrong or over.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleared_at: Option<Timestamp>,
    /// By whom.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleared_by: Option<String>,
}

impl HoneypotTag {
    /// Whether it still says something about `decoy` as it is: not cleared, and the decoy
    /// still has one of the addresses.
    pub fn stands(&self, addresses: &[IpAddr]) -> bool {
        self.cleared_at.is_none() && self.addresses.iter().any(|a| addresses.contains(a))
    }

    /// Since when it has been seen said.
    pub fn since(&self) -> Timestamp {
        self.first_observed_at
            .map_or(self.observed_at, |first| first.min(self.observed_at))
    }

    /// How the health view names it.
    pub fn label(&self) -> String {
        let day: String = self.observed_at.to_string().chars().take(10).collect();
        format!("{}: {} ({day})", self.source, self.tag)
    }
}

/// A finding as served.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct HoneypotTagView {
    /// The finding.
    #[serde(flatten)]
    pub finding: HoneypotTag,
    /// Whether it counts against the decoy now.
    pub standing: bool,
}

/// What an analyst records.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecordHoneypotTag {
    /// Decoy.
    pub decoy: DecoyId,
    /// The tagged address; absent: every address the decoy has now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<IpAddr>,
    /// Who says so (1 to 100 characters).
    pub source: String,
    /// What they call it (1 to 100 characters).
    pub tag: String,
    /// When it was seen; absent: now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at: Option<Timestamp>,
    /// Where it can be read (at most 500 characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// A note (at most 2000 characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// One finding of an import, by address.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportedHoneypotTag {
    /// The tagged address. A finding about an address no decoy has is left out and listed.
    pub address: IpAddr,
    /// Who says so (1 to 100 characters).
    pub source: String,
    /// What they call it (1 to 100 characters).
    pub tag: String,
    /// When it was seen; absent: now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at: Option<Timestamp>,
    /// Where it can be read (at most 500 characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// A note (at most 2000 characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// An import of findings.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportHoneypotTags {
    /// The findings (1 to 1000).
    pub items: Vec<ImportedHoneypotTag>,
}

/// What an import did.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct HoneypotTagImport {
    /// Findings recorded.
    pub recorded: u32,
    /// Standing findings seen again.
    pub refreshed: u32,
    /// Addresses no decoy has.
    pub unmatched: Vec<IpAddr>,
}

/// Why a finding is set aside.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClearHoneypotTag {
    /// Why (at most 2000 characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

api_enum! {
    /// Why a decoy should be rotated.
    pub enum RotationCause {
        /// It is publicly tagged as a honeypot.
        HoneypotTag => "honeypot_tag",
        /// It is marked burned.
        MarkedBurned => "marked_burned",
    }
}

/// The advice of docs/03 §12: rotate a decoy that was found out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct RotationAdvice {
    /// Why.
    pub because: RotationCause,
    /// The earliest observation of the standing findings, when they are the cause.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<Timestamp>,
    /// What to do.
    pub advice: String,
}

/// The rotation advice for a decoy in `lifecycle`, `tagged` saying whether it is publicly
/// tagged and `since` since when. Only a decoy that is exposed, and not already rotating, is
/// advised: nothing can have found out one that answers nowhere.
pub fn rotation_advice(
    lifecycle: LifecycleState,
    tagged: bool,
    since: Option<Timestamp>,
) -> Option<RotationAdvice> {
    if !lifecycle.is_exposed() || lifecycle == LifecycleState::Rotating {
        return None;
    }
    let (because, since) = if tagged {
        (RotationCause::HoneypotTag, since)
    } else if lifecycle == LifecycleState::Burned {
        (RotationCause::MarkedBurned, None)
    } else {
        return None;
    };
    Some(RotationAdvice {
        because,
        since,
        advice: "Rotate the decoy to new addresses and another persona, and send the session \
                 that most likely identified it to the lab."
            .to_owned(),
    })
}

/// The standing findings of each decoy.
pub async fn standing(
    ctx: &Ctx,
    decoys: &[Decoy],
) -> Result<BTreeMap<DecoyId, Vec<HoneypotTag>>, ApiError> {
    let addresses: BTreeMap<DecoyId, &[IpAddr]> = decoys
        .iter()
        .map(|d| (d.id, d.addresses.as_slice()))
        .collect();
    let mut out: BTreeMap<DecoyId, Vec<HoneypotTag>> = BTreeMap::new();
    for (_, v) in tags_repo(ctx)?.scan(SCAN).await? {
        let tag = v.value;
        if addresses.get(&tag.decoy).is_some_and(|a| tag.stands(a)) {
            out.entry(tag.decoy).or_default().push(tag);
        }
    }
    for tags in out.values_mut() {
        tags.sort_by(|a, b| {
            b.observed_at
                .cmp(&a.observed_at)
                .then_with(|| a.id.to_string().cmp(&b.id.to_string()))
        });
    }
    Ok(out)
}

/// The fields `listHoneypotTags` filters and sorts by.
pub fn fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Identifier.")
            .keyword("decoy", "/decoy", "Decoy.")
            .keyword("source", "/source", "Who says so.")
            .sortable()
            .keyword("tag", "/tag", "What they call it.")
            .enumeration(
                "origin",
                "/origin",
                "How it got here.",
                crate::enum_values!(TagOrigin),
            )
            .date("observed_at", "/observed_at", "When it was seen.")
            .sortable()
            .time()
            .boolean("standing", "/standing", "Whether it counts now.")
            .free_text("/source")
            .build()
    });
    &SET
}

fn tags_repo(ctx: &Ctx) -> Result<Arc<dyn Repository<HoneypotTag>>, ApiError> {
    ctx.port::<dyn Repository<HoneypotTag>>()
}

/// The decoys that are not retired.
async fn live_decoys(ctx: &Ctx) -> Result<Vec<Decoy>, ApiError> {
    Ok(repo_of::<Decoy>(ctx)?
        .scan(SCAN)
        .await?
        .into_iter()
        .map(|(_, v)| v.value.spec)
        .filter(|d| d.lifecycle != LifecycleState::Retired)
        .collect())
}

fn view(finding: HoneypotTag, addresses: &BTreeMap<DecoyId, Vec<IpAddr>>) -> HoneypotTagView {
    let standing = addresses
        .get(&finding.decoy)
        .is_some_and(|a| finding.stands(a));
    HoneypotTagView { finding, standing }
}

/// A word of a finding: trimmed, not empty, bounded, printable.
fn word(field: &str, value: &str, max: usize) -> Result<String, ApiError> {
    let value = value.trim();
    if value.is_empty() || value.chars().count() > max || value.chars().any(char::is_control) {
        return Err(ApiError::invalid_field(
            field,
            format!("1 to {max} printable characters"),
        ));
    }
    Ok(value.to_owned())
}

fn optional(field: &str, value: Option<&str>, max: usize) -> Result<Option<String>, ApiError> {
    match value.map(str::trim).filter(|v| !v.is_empty()) {
        None => Ok(None),
        Some(v) => word(field, v, max).map(Some),
    }
}

/// What both ways of recording carry, checked.
struct Finding {
    source: String,
    tag: String,
    observed_at: Timestamp,
    reference: Option<String>,
    note: Option<String>,
}

impl Finding {
    #[allow(clippy::too_many_arguments)]
    fn checked(
        at: &str,
        source: &str,
        tag: &str,
        observed_at: Option<Timestamp>,
        reference: Option<&str>,
        note: Option<&str>,
        now: Timestamp,
    ) -> Result<Self, ApiError> {
        let observed_at = observed_at.unwrap_or(now);
        if observed_at
            .unix_seconds()
            .saturating_sub(now.unix_seconds())
            > MAX_AHEAD_SECONDS
        {
            return Err(ApiError::invalid_field(
                format!("{at}observed_at"),
                "is in the future",
            ));
        }
        Ok(Self {
            source: word(&format!("{at}source"), source, MAX_WORD)?,
            tag: word(&format!("{at}tag"), tag, MAX_WORD)?,
            observed_at,
            reference: optional(&format!("{at}reference"), reference, MAX_REFERENCE)?,
            note: optional(&format!("{at}note"), note, MAX_NOTE)?,
        })
    }
}

/// Records `finding` against `addresses` of `decoy`, or refreshes the standing one that says
/// the same: a daily import does not pile them up. The bool says it was new.
async fn record_one(
    ctx: &Ctx,
    held: &mut Vec<(String, Versioned<HoneypotTag>)>,
    decoy: DecoyId,
    addresses: Vec<IpAddr>,
    finding: Finding,
    origin: TagOrigin,
) -> Result<(HoneypotTag, bool), ApiError> {
    let repo = tags_repo(ctx)?;
    let same = held.iter_mut().find(|(_, v)| {
        let t = &v.value;
        t.decoy == decoy
            && t.cleared_at.is_none()
            && t.source.eq_ignore_ascii_case(&finding.source)
            && t.tag.eq_ignore_ascii_case(&finding.tag)
            && t.addresses.iter().any(|a| addresses.contains(a))
    });
    if let Some((key, current)) = same {
        let before = current.value.clone();
        let mut next = before.clone();
        next.first_observed_at = Some(before.since().min(finding.observed_at));
        next.observed_at = next.observed_at.max(finding.observed_at);
        let mut all: BTreeSet<IpAddr> = next.addresses.iter().copied().collect();
        all.extend(addresses);
        next.addresses = all.into_iter().collect();
        next.reference = finding.reference.or(next.reference);
        next.note = finding.note.or(next.note);
        ctx.audit_write(
            AuditEvent::object("honeypot_tag", next.id.to_string())
                .before(&before)
                .after(&next),
        )
        .await?;
        *current = repo.update(key, current.revision, next.clone()).await?;
        return Ok((next, false));
    }
    let tag = HoneypotTag {
        id: HoneypotTagId::generate(ctx.env()),
        decoy,
        addresses,
        source: finding.source,
        tag: finding.tag,
        observed_at: finding.observed_at,
        first_observed_at: Some(finding.observed_at),
        reference: finding.reference,
        note: finding.note,
        origin,
        recorded_at: ctx.now(),
        recorded_by: ctx.principal().id.clone(),
        cleared_at: None,
        cleared_by: None,
    };
    ctx.audit_write(AuditEvent::object("honeypot_tag", tag.id.to_string()).after(&tag))
        .await?;
    let key = tag.id.to_string();
    let stored = repo.insert(&key, tag.clone()).await?;
    held.push((key, stored));
    Ok((tag, true))
}

/// `GET /api/v1/fleet/honeypot-tags`.
pub(super) async fn list(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let addresses: BTreeMap<DecoyId, Vec<IpAddr>> = live_decoys(&ctx)
        .await?
        .into_iter()
        .map(|d| (d.id, d.addresses))
        .collect();
    // Whether a finding stands is not stored: the filter is applied to the views.
    let findings = tags_repo(&ctx)?.scan(SCAN).await?;
    let views = Arc::new(MemoryRepository::<HoneypotTagView>::new(SCAN));
    for (id, v) in findings {
        views.insert(&id, view(v.value, &addresses)).await?;
    }
    ctx.list(req, repo_source(views, |_, v| v.value)).await
}

/// `POST /api/v1/fleet/honeypot-tags`.
pub(super) async fn record(
    ctx: Ctx,
    ApiJson(body): ApiJson<RecordHoneypotTag>,
) -> Result<Response, ApiError> {
    let decoy = repo_of::<Decoy>(&ctx)?
        .get(&body.decoy.to_string())
        .await?
        .map(|v| v.value.spec)
        .filter(|d| d.lifecycle != LifecycleState::Retired)
        .ok_or_else(|| ApiError::not_found("decoy"))?;
    let addresses = match body.address {
        Some(a) if decoy.addresses.contains(&a) => vec![a],
        Some(_) => {
            return Err(ApiError::invalid_field(
                "address",
                "the decoy has no such address",
            ));
        }
        None => decoy.addresses.clone(),
    };
    if addresses.is_empty() {
        return Err(ApiError::invalid_field("decoy", "it has no address"));
    }
    let finding = Finding::checked(
        "",
        &body.source,
        &body.tag,
        body.observed_at,
        body.reference.as_deref(),
        body.note.as_deref(),
        ctx.now(),
    )?;
    let mut held = tags_repo(&ctx)?.scan(SCAN).await?;
    let (tag, _) = record_one(
        &ctx,
        &mut held,
        decoy.id,
        addresses,
        finding,
        TagOrigin::Analyst,
    )
    .await?;
    let standing = tag.stands(&decoy.addresses);
    Ok((
        StatusCode::CREATED,
        Json(HoneypotTagView {
            finding: tag,
            standing,
        }),
    )
        .into_response())
}

/// `POST /api/v1/fleet/honeypot-tags/import`.
pub(super) async fn import(
    ctx: Ctx,
    ApiJson(body): ApiJson<ImportHoneypotTags>,
) -> Result<Json<HoneypotTagImport>, ApiError> {
    if body.items.is_empty() || body.items.len() > MAX_IMPORT {
        return Err(ApiError::invalid_field(
            "items",
            format!("1 to {MAX_IMPORT} findings"),
        ));
    }
    let now = ctx.now();
    let mut by_address: BTreeMap<IpAddr, Vec<DecoyId>> = BTreeMap::new();
    for d in live_decoys(&ctx).await? {
        for a in &d.addresses {
            by_address.entry(*a).or_default().push(d.id);
        }
    }
    // Every entry is checked before any is recorded.
    let mut findings = Vec::with_capacity(body.items.len());
    for (i, item) in body.items.iter().enumerate() {
        findings.push((
            item.address,
            Finding::checked(
                &format!("items.{i}."),
                &item.source,
                &item.tag,
                item.observed_at,
                item.reference.as_deref(),
                item.note.as_deref(),
                now,
            )?,
        ));
    }
    let mut held = tags_repo(&ctx)?.scan(SCAN).await?;
    let mut out = HoneypotTagImport {
        recorded: 0,
        refreshed: 0,
        unmatched: Vec::new(),
    };
    let mut unmatched: BTreeSet<IpAddr> = BTreeSet::new();
    let received = findings.len();
    // The import is recorded even when it changes nothing: that it was sent is a fact too.
    ctx.audit(AuditEvent::object("honeypot_tag", "import").detail(json!({ "findings": received })))
        .await?;
    for (address, finding) in findings {
        let Some(decoys) = by_address.get(&address) else {
            unmatched.insert(address);
            continue;
        };
        for decoy in decoys {
            let again = Finding {
                source: finding.source.clone(),
                tag: finding.tag.clone(),
                observed_at: finding.observed_at,
                reference: finding.reference.clone(),
                note: finding.note.clone(),
            };
            let (_, new) = record_one(
                &ctx,
                &mut held,
                *decoy,
                vec![address],
                again,
                TagOrigin::Import,
            )
            .await?;
            if new {
                out.recorded = out.recorded.saturating_add(1);
            } else {
                out.refreshed = out.refreshed.saturating_add(1);
            }
        }
    }
    out.unmatched = unmatched.into_iter().collect();
    Ok(Json(out))
}

/// `POST /api/v1/fleet/honeypot-tags/{id}/clear`.
pub(super) async fn clear(
    ctx: Ctx,
    ApiPath(id): ApiPath<HoneypotTagId>,
    ApiJson(body): ApiJson<ClearHoneypotTag>,
) -> Result<Json<HoneypotTagView>, ApiError> {
    let repo = tags_repo(&ctx)?;
    let key = id.to_string();
    let current = repo
        .get(&key)
        .await?
        .ok_or_else(|| ApiError::not_found("honeypot tag"))?;
    if current.value.cleared_at.is_some() {
        return Err(ApiError::new(ErrorCode::Conflict).detail("it was cleared already"));
    }
    let note = optional("note", body.note.as_deref(), MAX_NOTE)?;
    let mut next = current.value.clone();
    next.cleared_at = Some(ctx.now());
    next.cleared_by = Some(ctx.principal().id.clone());
    next.note = note.or(next.note);
    ctx.audit_write(
        AuditEvent::object("honeypot_tag", key.clone())
            .before(&current.value)
            .after(&next),
    )
    .await?;
    repo.update(&key, current.revision, next.clone()).await?;
    Ok(Json(HoneypotTagView {
        finding: next,
        standing: false,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_finding_stands_while_the_decoy_has_the_address() {
        let env = rsh_base::TestEnv::new(1_767_225_600, 7);
        let a: IpAddr = [192, 0, 2, 1].into();
        let b: IpAddr = [192, 0, 2, 2].into();
        let mut tag = HoneypotTag {
            id: HoneypotTagId::generate(&env),
            decoy: DecoyId::generate(&env),
            addresses: vec![a],
            source: "engine".into(),
            tag: "honeypot".into(),
            observed_at: Timestamp::from_unix_seconds(1_767_225_600).unwrap(),
            first_observed_at: None,
            reference: None,
            note: None,
            origin: TagOrigin::Analyst,
            recorded_at: Timestamp::from_unix_seconds(1_767_225_600).unwrap(),
            recorded_by: "user:x".into(),
            cleared_at: None,
            cleared_by: None,
        };
        assert!(tag.stands(&[b, a]));
        assert!(!tag.stands(&[b]));
        assert_eq!(tag.label(), "engine: honeypot (2026-01-01)");
        // A record that predates the field has been seen since its one date.
        assert_eq!(tag.since(), tag.observed_at);
        tag.cleared_at = Some(tag.observed_at);
        assert!(!tag.stands(&[a]));
    }

    #[test]
    fn advice_is_for_a_decoy_that_was_found_out() {
        use LifecycleState as L;
        assert_eq!(rotation_advice(L::Active, false, None), None);
        assert_eq!(rotation_advice(L::Rotating, true, None), None);
        assert_eq!(rotation_advice(L::Retired, true, None), None);
        assert_eq!(rotation_advice(L::Draft, true, None), None);
        assert_eq!(
            rotation_advice(L::Active, true, None).map(|a| a.because),
            Some(RotationCause::HoneypotTag)
        );
        assert_eq!(
            rotation_advice(L::Burned, false, None).map(|a| a.because),
            Some(RotationCause::MarkedBurned)
        );
        assert_eq!(
            rotation_advice(L::Burned, true, None).map(|a| a.because),
            Some(RotationCause::HoneypotTag)
        );
    }

    #[test]
    fn words_are_bounded_and_printable() {
        assert_eq!(
            word("tag", "  honeypot ", 20).ok().as_deref(),
            Some("honeypot")
        );
        for bad in ["", "   ", "a\nb", "a\u{0}b", &"x".repeat(21)] {
            assert!(word("tag", bad, 20).is_err(), "{bad:?}");
        }
        assert_eq!(optional("note", Some("  "), 5).ok(), Some(None));
    }
}
