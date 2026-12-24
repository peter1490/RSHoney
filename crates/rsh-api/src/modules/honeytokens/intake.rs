//! The intake of honeytoken trips seen in production logs (docs/05 §5, "SIEM In").
//!
//! A SIEM reports a token it matched (by identifier), the value it saw, or the log line that
//! holds it. Values and lines are used to find the token and then dropped: neither they nor any
//! part of them is stored, logged or audited. Each new trip raises one critical alert per token, production system and
//! day (docs/05 §6: a honeytoken used on a production system), which the event watcher
//! announces to subscribed webhooks, as it announces the trip.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use axum::Json;
use rsh_core::ports::SecretBox;
use rsh_core::{AlertId, HoneytokenId, Severity, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use super::model::{
    KeyStanding, ObservedOn, TOKEN_VALUE_CONTEXT, TokenMinter, TokenTrip, TripMethod, TripSource,
    TripStore,
};
use super::{Honeytoken, placements_of, placements_repo, tokens};
use crate::app::{ApiJson, Ctx};
use crate::audit::AuditEvent;
use crate::error::{ApiError, ErrorCode};
use crate::ids::TokenTripId;
use crate::macros::api_enum;
use crate::modules::detection::alerts::{Alert, AlertStatus};
use crate::store::{Repository, StoreError};

/// Most reports of one request.
pub const MAX_REPORTS: usize = 100;
/// Longest value, bytes.
const MAX_VALUE: usize = 4096;
/// Longest log line, bytes.
const MAX_LINE: usize = 16 * 1024;
/// Most tokens one line is taken to hold.
const MAX_PER_LINE: usize = 8;
/// Most tokens read.
const SCAN: usize = 100_000;
/// How far ahead of the clock a sighting may be dated.
const MAX_AHEAD_SECONDS: i64 = 86_400;
/// The rule the alerts name.
pub const ALERT_RULE: &str = "honeytoken.production";

/// One sighting. Exactly one of `token_id`, `value` and `line`.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReportedTrip {
    /// The token, when the SIEM matched an exported detection entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_id: Option<HoneytokenId>,
    /// The value as seen (at most 4096 bytes). Used to find the token; never stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// The log line holding it (at most 16384 bytes), for deployments whose tokens carry their
    /// own check (a keyring minter). Used to find the token; never stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<String>,
    /// The production system it was seen on (1 to 200 characters).
    pub system: String,
    /// When it was seen; absent: now. Give it, or a `reference`, so that a report sent twice
    /// is counted once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<Timestamp>,
    /// Who used it, when the log says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<IpAddr>,
    /// The field it was in (at most 100 characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// The SIEM's own identifier of the event (at most 200 characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
}

impl std::fmt::Debug for ReportedTrip {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReportedTrip")
            .field("token_id", &self.token_id)
            .field("system", &self.system)
            .field("reference", &self.reference)
            .finish_non_exhaustive()
    }
}

/// Sightings reported together.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReportTrips {
    /// 1 to 100.
    pub reports: Vec<ReportedTrip>,
}

api_enum! {
    /// What became of one report.
    pub enum ReportOutcome {
        /// A trip was recorded.
        Recorded => "recorded",
        /// It was recorded already.
        Duplicate => "duplicate",
        /// Nothing in it is a token of this platform.
        Unrecognised => "unrecognised",
    }
}

/// What became of one report.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ReportResult {
    /// Index of the report in the request.
    pub index: u32,
    /// What became of it.
    pub outcome: ReportOutcome,
    /// The token found (one result per token: a line may hold several).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_id: Option<HoneytokenId>,
    /// The trip.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trip_id: Option<TokenTripId>,
    /// The alert it is part of.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_id: Option<AlertId>,
}

/// What became of the reports.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct TripsReported {
    /// Trips recorded.
    pub recorded: u32,
    /// Sightings recorded already.
    pub duplicates: u32,
    /// Reports that named no token.
    pub unrecognised: u32,
    /// Per report and token.
    pub results: Vec<ReportResult>,
}

/// How a report named its token.
struct Found {
    token: Honeytoken,
    method: TripMethod,
    key_standing: Option<KeyStanding>,
    transformations: Vec<String>,
}

impl Found {
    fn exact(token: Honeytoken) -> Self {
        Self {
            token,
            method: TripMethod::SiemMatch,
            key_standing: None,
            transformations: Vec::new(),
        }
    }
}

/// The tokens, by every name a report may give them.
struct Tokens {
    by_id: HashMap<HoneytokenId, Honeytoken>,
    by_hash: HashMap<String, HoneytokenId>,
    by_placement: BTreeMap<(String, u32), HoneytokenId>,
}

impl Tokens {
    async fn load(ctx: &Ctx) -> Result<Self, ApiError> {
        let mut out = Self {
            by_id: HashMap::new(),
            by_hash: HashMap::new(),
            by_placement: BTreeMap::new(),
        };
        for (_, v) in tokens(ctx)?.scan(SCAN).await? {
            let t = v.value.token;
            out.by_hash.insert(t.value_hash.clone(), t.id);
            out.by_placement
                .insert((t.descriptor.clone(), t.minter_placement), t.id);
            out.by_id.insert(t.id, t);
        }
        Ok(out)
    }

    /// The tokens the minter recognises in `text`.
    fn recognised(&self, minter: &dyn TokenMinter, text: &[u8]) -> Option<Vec<Found>> {
        let mut seen = BTreeSet::new();
        Some(
            minter
                .recognise(text)?
                .into_iter()
                .filter_map(|r| {
                    let id = *self.by_placement.get(&(r.descriptor, r.minter_placement))?;
                    let token = seen.insert(id).then(|| self.by_id.get(&id).cloned())??;
                    Some(Found {
                        token,
                        method: TripMethod::Mac,
                        key_standing: r.key_standing,
                        transformations: r.transformations,
                    })
                })
                .take(MAX_PER_LINE)
                .collect(),
        )
    }
}

fn printable(at: &str, field: &str, value: &str, max: usize) -> Result<(), ApiError> {
    if value.trim().is_empty() || value.chars().count() > max || value.chars().any(char::is_control)
    {
        return Err(ApiError::invalid_field(
            format!("{at}{field}"),
            format!("1 to {max} printable characters"),
        ));
    }
    Ok(())
}

fn check(i: usize, r: &ReportedTrip, now: Timestamp) -> Result<(), ApiError> {
    let at = format!("reports.{i}.");
    let named = usize::from(r.token_id.is_some())
        + usize::from(r.value.is_some())
        + usize::from(r.line.is_some());
    if named != 1 {
        return Err(ApiError::invalid_field(
            format!("reports.{i}"),
            "exactly one of token_id, value and line",
        ));
    }
    for (name, text, max) in [("value", &r.value, MAX_VALUE), ("line", &r.line, MAX_LINE)] {
        if text.as_ref().is_some_and(|t| t.is_empty() || t.len() > max) {
            return Err(ApiError::invalid_field(
                format!("{at}{name}"),
                format!("1 to {max} bytes"),
            ));
        }
    }
    printable(&at, "system", &r.system, 200)?;
    if let Some(f) = &r.field {
        printable(&at, "field", f, 100)?;
    }
    if let Some(f) = &r.reference {
        printable(&at, "reference", f, 200)?;
    }
    if r.at
        .is_some_and(|t| t.unix_seconds().saturating_sub(now.unix_seconds()) > MAX_AHEAD_SECONDS)
    {
        return Err(ApiError::invalid_field(
            format!("{at}at"),
            "is in the future",
        ));
    }
    Ok(())
}

/// An identifier made from `parts`, dated `at_ms`: the same sighting gets the same one.
fn derived(at_ms: i64, parts: &[&str]) -> Uuid {
    let mut key = String::new();
    for p in parts {
        // The length keeps `("ab", "c")` apart from `("a", "bc")`.
        key.push_str(&p.len().to_string());
        key.push(':');
        key.push_str(p);
    }
    crate::backend::projected::derived_uuid(at_ms, &key)
}

fn millis(t: Timestamp) -> i64 {
    t.unix_seconds().saturating_mul(1000)
}

/// Raises the alert of `token` on `system` for the day of `at`, unless it is raised.
async fn alert(
    ctx: &Ctx,
    token: &Honeytoken,
    system: &str,
    at: Timestamp,
    source_ip: Option<IpAddr>,
) -> Result<AlertId, ApiError> {
    let day = at.unix_seconds().div_euclid(86_400);
    let uuid = derived(
        day.saturating_mul(86_400_000),
        &[ALERT_RULE, &token.id.to_string(), system, &day.to_string()],
    );
    let id = AlertId::from_uuid(uuid).map_err(|_| ApiError::internal())?;
    let alerts = ctx.port::<dyn Repository<Alert>>()?;
    if alerts.get(&id.to_string()).await?.is_some() {
        return Ok(id);
    }
    let alert = Alert {
        id,
        title: crate::error::clip(
            &format!(
                "Honeytoken \"{}\" used on production system {system}",
                token.name
            ),
            250,
        ),
        severity: Severity::Critical,
        status: AlertStatus::Open,
        rule: Some(ALERT_RULE.to_owned()),
        raised_at: ctx.now(),
        sessions: Vec::new(),
        sessions_total: None,
        sessions_cut: None,
        decoy_id: token.decoys.first().map(ToString::to_string),
        source_ip,
        actor_id: None,
        assignee: None,
        acknowledged_by: None,
        acknowledged_at: None,
        closed_by: None,
        closed_at: None,
        close_reason: None,
        close_comment: None,
        case_id: None,
        suppressed_by: None,
        decoy_exposure: None,
        exposure_correlation: None,
    };
    ctx.audit(
        AuditEvent::object("alert", id.to_string())
            .action("honeytoken.trips.alert")
            .after(&alert),
    )
    .await?;
    match alerts.insert(&id.to_string(), alert).await {
        Ok(_) | Err(StoreError::AlreadyExists) => Ok(id),
        Err(e) => Err(e.into()),
    }
}

/// `POST /api/v1/honeytokens/trips`.
pub(super) async fn report(
    ctx: Ctx,
    ApiJson(body): ApiJson<ReportTrips>,
) -> Result<Json<TripsReported>, ApiError> {
    if body.reports.is_empty() || body.reports.len() > MAX_REPORTS {
        return Err(ApiError::invalid_field(
            "reports",
            format!("1 to {MAX_REPORTS} reports"),
        ));
    }
    let now = ctx.now();
    for (i, r) in body.reports.iter().enumerate() {
        check(i, r, now)?;
    }
    ctx.take_intake(body.reports.len())?;
    let store = ctx.port::<dyn TripStore>()?;
    let minter = ctx.port::<dyn TokenMinter>().ok();
    if body.reports.iter().any(|r| r.line.is_some())
        && minter.as_ref().is_none_or(|m| m.recognise(b"").is_none())
    {
        return Err(ApiError::new(ErrorCode::ValidationFailed).detail(
            "this deployment cannot find a token in a log line (no keyring minter is \
             configured): report the value or the token_id",
        ));
    }
    let secrets = if body.reports.iter().any(|r| r.value.is_some()) {
        Some(ctx.port::<dyn SecretBox>()?)
    } else {
        None
    };
    let tokens = Tokens::load(&ctx).await?;
    ctx.audit(
        AuditEvent::object("token_trip", "intake")
            .action("honeytoken.trips.report")
            .detail(json!({ "reports": body.reports.len() })),
    )
    .await?;
    let mut out = TripsReported {
        recorded: 0,
        duplicates: 0,
        unrecognised: 0,
        results: Vec::new(),
    };
    for (i, r) in body.reports.iter().enumerate() {
        let index = u32::try_from(i).unwrap_or(u32::MAX);
        let found = if let Some(id) = r.token_id {
            tokens
                .by_id
                .get(&id)
                .cloned()
                .map(Found::exact)
                .into_iter()
                .collect()
        } else if let (Some(value), Some(secrets)) = (&r.value, &secrets) {
            let hash = secrets
                .keyed_hash(TOKEN_VALUE_CONTEXT, value.as_bytes())
                .await
                .map_err(|_| ApiError::unavailable().detail("the secret service is unavailable"))?;
            match tokens
                .by_hash
                .get(&hash)
                .and_then(|id| tokens.by_id.get(id))
            {
                Some(t) => vec![Found::exact(t.clone())],
                // Not the value as minted: encoded, or with something around it.
                None => minter
                    .as_ref()
                    .and_then(|m| tokens.recognised(m.as_ref(), value.as_bytes()))
                    .unwrap_or_default(),
            }
        } else if let (Some(line), Some(minter)) = (&r.line, &minter) {
            tokens
                .recognised(minter.as_ref(), line.as_bytes())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        if found.is_empty() {
            out.unrecognised = out.unrecognised.saturating_add(1);
            out.results.push(ReportResult {
                index,
                outcome: ReportOutcome::Unrecognised,
                token_id: None,
                trip_id: None,
                alert_id: None,
            });
            continue;
        }
        // As they are stored and compared: a report that differs by blanks is the same.
        let system = r.system.trim();
        let field = r.field.as_deref().map(str::trim);
        let reference = r.reference.as_deref().map(str::trim);
        for f in found {
            let at = r.at.unwrap_or(now);
            let token_id = f.token.id.to_string();
            let source = r.source_ip.map(|a| a.to_string()).unwrap_or_default();
            let when = at.unix_seconds().to_string();
            // The SIEM's identifier names the event whenever it is reported again (the trip
            // identifier is then dated by the token, which does not move); without one, the
            // sighting is what names it.
            let uuid = match reference {
                Some(reference) => derived(
                    millis(f.token.created_at),
                    &["reference", &token_id, system, reference],
                ),
                None => derived(
                    millis(at),
                    &[
                        "sighting",
                        &token_id,
                        system,
                        &source,
                        field.unwrap_or(""),
                        &when,
                    ],
                ),
            };
            let id = TokenTripId::from_uuid(uuid).map_err(|_| ApiError::internal())?;
            // Recorded before: nothing is raised for it again.
            if let Some(known) = store.find(id).await? {
                out.duplicates = out.duplicates.saturating_add(1);
                out.results.push(ReportResult {
                    index,
                    outcome: ReportOutcome::Duplicate,
                    token_id: Some(f.token.id),
                    trip_id: Some(id),
                    alert_id: known.alert_id,
                });
                continue;
            }
            let (placements, more) =
                placements_of(placements_repo(&ctx)?.as_ref(), f.token.id, 2).await?;
            let placement_id = match placements.as_slice() {
                [one] if !more => Some(one.id),
                _ => None,
            };
            let alert_id = alert(&ctx, &f.token, system, at, r.source_ip).await?;
            let trip = TokenTrip {
                id,
                token_id: f.token.id,
                kind: f.token.kind,
                at,
                observed_on: ObservedOn::Production,
                observed_system: system.to_owned(),
                trip_source: TripSource::Siem,
                method: f.method,
                key_standing: f.key_standing,
                placement_id,
                session_id: None,
                decoy_id: None,
                source_ip: r.source_ip,
                transformations: f.transformations,
                // Text around the token is what else the line said (other people's
                // secrets included): none of it is kept.
                context: None,
                field: field.map(str::to_owned),
                alert_id: Some(alert_id),
            };
            ctx.audit(
                AuditEvent::object("token_trip", id.to_string())
                    .action("honeytoken.trips.record")
                    .after(&trip),
            )
            .await?;
            let outcome = if store.record(&trip).await? {
                out.recorded = out.recorded.saturating_add(1);
                ReportOutcome::Recorded
            } else {
                out.duplicates = out.duplicates.saturating_add(1);
                ReportOutcome::Duplicate
            };
            out.results.push(ReportResult {
                index,
                outcome,
                token_id: Some(f.token.id),
                trip_id: Some(id),
                alert_id: Some(alert_id),
            });
        }
    }
    Ok(Json(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_of_sightings_are_stable_and_apart() {
        let a = derived(1_000, &["ab", "c"]);
        assert_eq!(a, derived(1_000, &["ab", "c"]));
        assert_ne!(a, derived(1_000, &["a", "bc"]));
        assert_ne!(a, derived(2_000, &["ab", "c"]));
        assert!(TokenTripId::from_uuid(a).is_ok());
        assert!(AlertId::from_uuid(a).is_ok());
    }

    proptest::proptest! {
        #[test]
        fn a_report_of_any_text_is_refused_or_bounded(
            value in proptest::option::of("\\PC{0,64}"),
            line in proptest::option::of("\\PC{0,64}"),
            system in "\\PC{0,300}",
            at in proptest::option::of(0_i64..4_000_000_000),
        ) {
            let r = ReportedTrip {
                token_id: None,
                value,
                line,
                system,
                at: at.and_then(Timestamp::from_unix_seconds),
                source_ip: None,
                field: None,
                reference: None,
            };
            let now = Timestamp::from_unix_seconds(1_800_000_000).unwrap();
            if check(0, &r, now).is_ok() {
                proptest::prop_assert!(r.value.is_some() != r.line.is_some());
                proptest::prop_assert!(r.system.chars().count() <= 200);
                proptest::prop_assert!(!r.system.chars().any(char::is_control));
            }
        }
    }
}
