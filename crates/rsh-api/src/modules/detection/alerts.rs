//! Alerts: list, detail, acknowledge, assign, close with a reason, link to a case; suppression
//! and mute rules with a mandatory expiry.

use std::net::IpAddr;
use std::sync::{Arc, LazyLock};

use axum::response::Response;
use http::StatusCode;
use rsh_alert::console::{MatchField, MatchTest, Matcher};
use rsh_base::BoxFuture;
use rsh_core::vocab::Severity;
use rsh_core::{ActorId, AlertId, CaseId, SessionId, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::app::{ApiJson, ApiPath, Ctx, ListReq, tagged};
use crate::audit::AuditEvent;
use crate::error::{ApiError, ErrorCode};
use crate::etag::{IfMatch, etag};
use crate::ids::SuppressionId;
use crate::list::FieldSet;
use crate::list::filter::{Filter, FilterLimits, Predicate, Term};
use crate::macros::api_enum;
use crate::modules::admin::settings::AlertSessionCoverage;
use crate::modules::cases::CaseDirectory;
use crate::modules::cases::{cover, kept_evidence, session_coverage, shield};
use crate::modules::shared::{Resource, Stored, repo_source};
use crate::store::{Repository, Versioned};

use super::live::{LiveAlertConfig, enforced_of, refusal};

api_enum! {
    /// Triage state of an alert.
    pub enum AlertStatus {
        /// New.
        Open => "open",
        /// Someone is on it.
        Acknowledged => "acknowledged",
        /// Done.
        Closed => "closed",
    }
}

api_enum! {
    /// Why an alert was closed.
    pub enum CloseReason {
        /// Malicious activity confirmed and handled.
        TruePositive => "true_positive",
        /// Not malicious.
        FalsePositive => "false_positive",
        /// Authorised activity (pentest, scanner).
        Authorised => "authorised",
        /// Same as another alert.
        Duplicate => "duplicate",
        /// Real but not worth action.
        Benign => "benign",
    }
}

/// An alert.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Alert {
    /// Identifier.
    pub id: AlertId,
    /// Title.
    pub title: String,
    /// Severity (docs/05 §6).
    pub severity: Severity,
    /// Triage state.
    pub status: AlertStatus,
    /// Rule that raised it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// Raised at.
    pub raised_at: Timestamp,
    /// Sessions.
    #[serde(default)]
    pub sessions: Vec<SessionId>,
    /// How many sessions the alert has, at least, when `sessions` lists only some of them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sessions_total: Option<u64>,
    /// Set when `sessions` lists only some of the alert's sessions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sessions_cut: Option<bool>,
    /// Decoy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy_id: Option<String>,
    /// Source address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<IpAddr>,
    /// Actor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<ActorId>,
    /// Assignee (principal identifier).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignee: Option<String>,
    /// Acknowledged by.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acknowledged_by: Option<String>,
    /// Acknowledged at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acknowledged_at: Option<Timestamp>,
    /// Closed by.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_by: Option<String>,
    /// Closed at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<Timestamp>,
    /// Close reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_reason: Option<CloseReason>,
    /// Close comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_comment: Option<String>,
    /// Linked case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_id: Option<CaseId>,
    /// Suppression or mute rule that matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppressed_by: Option<SuppressionId>,
    /// Exposure class of the decoy that raised it, as the pipeline computed it (W3).
    /// Read-only: set by the pipeline, kept through every analyst change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy_exposure: Option<rsh_core::vocab::ExposureClass>,
    /// Exposure correlation (W1): the organisation's own assets affected by what the alert is
    /// about (products, versions, owners), as the pipeline computed it; open shape, bounded by
    /// the writer. Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exposure_correlation: Option<serde_json::Value>,
}

/// An alert as served.
#[derive(Serialize, JsonSchema)]
pub struct AlertView {
    /// The alert.
    #[serde(flatten)]
    pub alert: Alert,
    /// Revision.
    pub revision: u64,
    /// Entity tag.
    pub etag: String,
    /// In the answer of `linkAlertToCase` for an alert that lists only some of its sessions: what
    /// the case keeps of them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_sessions: Option<AlertSessionCoverage>,
}

impl AlertView {
    /// The view of a stored alert.
    pub fn of(v: Versioned<Alert>) -> Self {
        let id = v.value.id.to_string();
        Self {
            evidence_sessions: None,
            etag: etag("alert", &id, v.revision),
            revision: v.revision,
            alert: v.value,
        }
    }
}

/// Filterable fields of alerts.
pub fn alert_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Alert identifier.")
            .text("title", "/title", "Title.")
            .enumeration(
                "severity",
                "/severity",
                "Severity.",
                crate::enum_values!(Severity),
            )
            .sortable()
            .enumeration(
                "status",
                "/status",
                "Triage state.",
                crate::enum_values!(AlertStatus),
            )
            .sortable()
            .keyword("rule", "/rule", "Rule.")
            .sortable()
            .date("raised_at", "/raised_at", "Raised at.")
            .sortable()
            .time()
            .keyword("session", "/sessions", "Session.")
            .keyword("decoy", "/decoy_id", "Decoy.")
            .ip("source.ip", "/source_ip", "Source address.")
            .keyword("actor", "/actor_id", "Actor.")
            .keyword("assignee", "/assignee", "Assignee.")
            .sortable()
            .keyword("case", "/case_id", "Linked case.")
            .enumeration(
                "close_reason",
                "/close_reason",
                "Close reason.",
                crate::enum_values!(CloseReason),
            )
            .free_text("/title")
            .build()
    });
    &SET
}

fn repo(ctx: &Ctx) -> Result<Arc<dyn Repository<Alert>>, ApiError> {
    ctx.port::<dyn Repository<Alert>>()
}

pub(super) async fn list(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let source = repo_source(repo(&ctx)?, |_, v| AlertView::of(v));
    ctx.list(req, source).await
}

async fn load(ctx: &Ctx, id: AlertId) -> Result<Versioned<Alert>, ApiError> {
    repo(ctx)?
        .get(&id.to_string())
        .await?
        .ok_or_else(|| ApiError::not_found("alert"))
}

pub(super) async fn get(ctx: Ctx, ApiPath(id): ApiPath<AlertId>) -> Result<Response, ApiError> {
    let v = AlertView::of(load(&ctx, id).await?);
    Ok(tagged(StatusCode::OK, &v.etag.clone(), &v))
}

async fn change(
    ctx: &Ctx,
    id: AlertId,
    if_match: &IfMatch,
    action: &str,
    f: impl FnOnce(&mut Alert) -> Result<(), ApiError>,
) -> Result<Response, ApiError> {
    let v = changed_view(ctx, id, if_match, action, f).await?;
    Ok(tagged(StatusCode::OK, &v.etag.clone(), &v))
}

async fn changed_view(
    ctx: &Ctx,
    id: AlertId,
    if_match: &IfMatch,
    action: &str,
    f: impl FnOnce(&mut Alert) -> Result<(), ApiError>,
) -> Result<AlertView, ApiError> {
    let cur = load(ctx, id).await?;
    let key = id.to_string();
    if_match.check(&etag("alert", &key, cur.revision))?;
    let mut next = cur.value.clone();
    f(&mut next)?;
    ctx.audit_write(
        AuditEvent::object("alert", id)
            .before(&cur.value)
            .after(&next)
            .action(action),
    )
    .await?;
    let v = AlertView::of(repo(ctx)?.update(&key, cur.revision, next).await?);
    super::webhooks::notify_alert(
        &ctx.state,
        super::webhooks::WebhookEvent::AlertUpdated,
        &v.alert,
    )
    .await;
    Ok(v)
}

pub(super) async fn ack(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<AlertId>,
) -> Result<Response, ApiError> {
    let (me, now) = (ctx.principal().id.clone(), ctx.now());
    change(&ctx, id, &if_match, "detection.alert.ack", |a| {
        if a.status != AlertStatus::Open {
            return Err(
                ApiError::new(ErrorCode::Conflict).detail("only open alerts can be acknowledged")
            );
        }
        a.status = AlertStatus::Acknowledged;
        a.acknowledged_by = Some(me);
        a.acknowledged_at = Some(now);
        Ok(())
    })
    .await
}

/// Assignment.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Assign {
    /// Principal identifier (`user:<subject>`), or null to unassign.
    pub assignee: Option<String>,
}

pub(super) async fn assign(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<AlertId>,
    ApiJson(body): ApiJson<Assign>,
) -> Result<Response, ApiError> {
    if let Some(a) = &body.assignee
        && (!a.starts_with("user:") || a.len() > 300 || a.chars().any(char::is_control))
    {
        return Err(ApiError::invalid_field(
            "assignee",
            "a principal identifier `user:<subject>`",
        ));
    }
    change(&ctx, id, &if_match, "detection.alert.assign", |a| {
        if a.status == AlertStatus::Closed {
            return Err(ApiError::new(ErrorCode::Conflict).detail("the alert is closed"));
        }
        a.assignee = body.assignee;
        Ok(())
    })
    .await
}

/// Closing.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Close {
    /// Reason (mandatory).
    pub reason: CloseReason,
    /// Comment.
    #[serde(default)]
    pub comment: Option<String>,
}

pub(super) async fn close(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<AlertId>,
    ApiJson(body): ApiJson<Close>,
) -> Result<Response, ApiError> {
    if body
        .comment
        .as_ref()
        .is_some_and(|c| c.chars().count() > 2000)
    {
        return Err(ApiError::invalid_field(
            "comment",
            "at most 2000 characters",
        ));
    }
    let (me, now) = (ctx.principal().id.clone(), ctx.now());
    change(&ctx, id, &if_match, "detection.alert.close", |a| {
        if a.status == AlertStatus::Closed {
            return Err(ApiError::new(ErrorCode::Conflict).detail("the alert is already closed"));
        }
        a.status = AlertStatus::Closed;
        a.closed_by = Some(me);
        a.closed_at = Some(now);
        a.close_reason = Some(body.reason);
        a.close_comment = body.comment;
        Ok(())
    })
    .await
}

/// Case link.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LinkCase {
    /// Case.
    pub case_id: CaseId,
}

pub(super) async fn link_case(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<AlertId>,
    ApiJson(body): ApiJson<LinkCase>,
) -> Result<Response, ApiError> {
    let cases = ctx.port::<dyn CaseDirectory>()?;
    if !cases
        .exists(body.case_id)
        .await
        .map_err(|_| ApiError::unavailable())?
    {
        return Err(ApiError::invalid_field("case_id", "no such case"));
    }
    // The alert's sessions become the case's evidence: before the link is stored.
    let shielded = shield(&ctx).await?;
    // The link is what a case knows its alert by. One person moving it would take evidence
    // out of a case that keeps it: a hold needs two to lift, and a legal period nobody ends.
    // Read under the shield, as holds are set.
    if let Some(from) = load(&ctx, id).await?.value.case_id
        && from != body.case_id
        && let Some(why) = kept_evidence(&ctx, from).await?
    {
        return Err(ApiError::new(ErrorCode::Conflict).detail(format!(
            "the alert is evidence of a case {why} and stays linked to it; attach it to the \
             other case as an item"
        )));
    }
    let mut v = changed_view(&ctx, id, &if_match, "detection.alert.link_case", |a| {
        a.case_id = Some(body.case_id);
        Ok(())
    })
    .await?;
    cover(shielded, body.case_id).await?;
    v.evidence_sessions = session_coverage(&ctx, &v.alert).await;
    Ok(tagged(StatusCode::OK, &v.etag.clone(), &v))
}

api_enum! {
    /// What a suppression rule does.
    pub enum SuppressionKind {
        /// Matching alerts are not raised (recorded as suppressed).
        Suppress => "suppress",
        /// Matching alerts are raised but not notified.
        Mute => "mute",
    }
}

/// A suppression or mute rule (always expiring).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Suppression {
    /// Identifier (assigned when absent).
    #[serde(default)]
    pub id: Option<SuppressionId>,
    /// Name.
    pub name: String,
    /// Suppress or mute.
    pub kind: SuppressionKind,
    /// Alerts it applies to, in the filter grammar over the alert fields.
    pub filter: String,
    /// Why.
    pub reason: String,
    /// Expiry (mandatory; at most the configured maximum ahead).
    pub expires_at: Timestamp,
    /// Enabled.
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

impl Resource for Suppression {
    const KIND: &'static str = "suppression";
    fn enforced<'a>(
        ctx: &'a Ctx,
        items: &'a [(String, Versioned<Stored<Self>>)],
    ) -> BoxFuture<'a, Option<Vec<bool>>> {
        Box::pin(async move {
            let now = ctx.now();
            // The engines leave out what is disabled or expired.
            Some(enforced_of(ctx, items, |_, s| s.enabled && s.expires_at > now).await)
        })
    }
    fn refused(ctx: &Ctx) -> BoxFuture<'_, Option<String>> {
        Box::pin(refusal(ctx))
    }
    const MAY_BE_NOT_CONFIGURED: bool = true;
    fn check_applicable(ctx: &Ctx) -> Result<(), ApiError> {
        ctx.port::<dyn LiveAlertConfig>().map(drop)
    }
    fn key(&self) -> String {
        self.id.map(|i| i.to_string()).unwrap_or_default()
    }
    fn fields() -> &'static FieldSet {
        static SET: LazyLock<FieldSet> = LazyLock::new(|| {
            FieldSet::builder("/spec/id")
                .keyword("id", "/spec/id", "Identifier.")
                .text("name", "/spec/name", "Name.")
                .sortable()
                .enumeration(
                    "kind",
                    "/spec/kind",
                    "Kind.",
                    crate::enum_values!(SuppressionKind),
                )
                .date("expires_at", "/spec/expires_at", "Expiry.")
                .sortable()
                .boolean("enabled", "/spec/enabled", "Enabled.")
                .keyword("created_by", "/meta/created_by", "Creator.")
                .date("created_at", "/meta/created_at", "Creation time.")
                .sortable()
                .time()
                .free_text("/spec/name")
                .free_text("/spec/reason")
                .build()
        });
        &SET
    }
    fn prepare_new(&mut self, ctx: &Ctx) {
        if self.id.is_none() {
            self.id = Some(SuppressionId::generate(ctx.env()));
        }
    }
    fn validate(&self, ctx: &Ctx) -> Result<(), ApiError> {
        if self.name.trim().is_empty() || self.name.chars().count() > 200 {
            return Err(ApiError::invalid_field("name", "1 to 200 characters"));
        }
        if self.reason.trim().is_empty() || self.reason.chars().count() > 1000 {
            return Err(ApiError::invalid_field("reason", "1 to 1000 characters"));
        }
        let now = ctx.now();
        let max = now
            .checked_add(ctx.config().suppression_max_lifetime)
            .ok_or_else(ApiError::internal)?;
        if self.expires_at <= now || self.expires_at > max {
            return Err(ApiError::invalid_field(
                "expires_at",
                format!(
                    "must be in the future and at most {} days ahead",
                    ctx.config().suppression_max_lifetime.as_secs() / 86_400
                ),
            ));
        }
        suppression_matcher(&self.filter, ctx.config().list.filter).map(drop)
    }
}

/// What a suppression can test: what is known when a rule fires.
const SUPPRESSIBLE: &str = "rule, severity, source.ip, decoy, session or actor";

/// The filter of a suppression in the form the alert engine applies. Refused: an expression
/// that does not parse, and one testing what the engine cannot know when it decides.
pub(crate) fn suppression_matcher(filter: &str, limits: FilterLimits) -> Result<Matcher, ApiError> {
    let parsed = crate::list::filter::parse(filter, alert_fields(), limits)
        .map_err(|p| crate::list::filter::body_problems_to_error("filter", p))?
        .ok_or_else(|| {
            ApiError::invalid_field("filter", "an empty filter would match every alert")
        })?;
    let matcher = matcher_of(&parsed).map_err(|e| ApiError::invalid_field("filter", e))?;
    if !matcher.within_bounds() {
        return Err(ApiError::invalid_field("filter", "nested too deeply"));
    }
    Ok(matcher)
}

fn matcher_of(filter: &Filter) -> Result<Matcher, String> {
    let all = |children: &[Filter]| {
        children
            .iter()
            .map(matcher_of)
            .collect::<Result<Vec<_>, _>>()
    };
    match filter {
        Filter::And(children) => all(children).map(Matcher::All),
        Filter::Or(children) => all(children).map(Matcher::Any),
        Filter::Not(child) => matcher_of(child).map(|m| Matcher::Not(Box::new(m))),
        Filter::Term(term) => term_of(term),
    }
}

fn term_of(term: &Term) -> Result<Matcher, String> {
    let name = term
        .field
        .and_then(|i| alert_fields().at(i))
        .map(|f| f.name.as_str())
        .ok_or_else(|| format!("bare words cannot be applied; test {SUPPRESSIBLE}"))?;
    let field = match name {
        "rule" => MatchField::Rule,
        "severity" => MatchField::Severity,
        "source.ip" => MatchField::SourceIp,
        "decoy" => MatchField::Decoy,
        "session" => MatchField::Session,
        "actor" => MatchField::Actor,
        other => {
            return Err(format!(
                "`{other}` is not known when a rule fires; test {SUPPRESSIBLE}"
            ));
        }
    };
    let test = match &term.predicate {
        Predicate::Exists => MatchTest::Exists,
        Predicate::Equals(v) => MatchTest::Equals(v.clone()),
        Predicate::Ip(ip) => MatchTest::Equals(ip.to_string()),
        Predicate::Cidr(ip, len) => MatchTest::Cidr(format!("{ip}/{len}")),
        Predicate::Glob(g) if g.anchored => MatchTest::Glob(g.pattern.clone()),
        Predicate::Glob(g) => MatchTest::Glob(format!("*{}*", g.pattern)),
        Predicate::Contains(v) => MatchTest::Glob(format!("*{v}*")),
        Predicate::Number(..) | Predicate::Date(..) | Predicate::Bool(_) => {
            return Err(format!("`{name}` cannot be compared this way"));
        }
    };
    Ok(Matcher::Term { field, test })
}

/// A stored suppression (for ports).
pub type StoredSuppression = Stored<Suppression>;

#[cfg(test)]
mod tests {
    use super::*;

    fn matcher(filter: &str) -> Result<Matcher, ApiError> {
        suppression_matcher(filter, FilterLimits::default())
    }

    fn term(field: MatchField, test: MatchTest) -> Matcher {
        Matcher::Term { field, test }
    }

    #[test]
    fn a_filter_becomes_the_engines_matcher() {
        let got =
            matcher("rule:auth.* AND (severity:low OR source.ip:203.0.113.0/24) AND NOT actor:*")
                .expect("compiles");
        assert_eq!(
            got,
            Matcher::All(vec![
                term(MatchField::Rule, MatchTest::Glob("auth.*".into())),
                Matcher::Any(vec![
                    term(MatchField::Severity, MatchTest::Equals("low".into())),
                    term(
                        MatchField::SourceIp,
                        MatchTest::Cidr("203.0.113.0/24".into())
                    ),
                ]),
                Matcher::Not(Box::new(term(MatchField::Actor, MatchTest::Exists))),
            ])
        );
        assert_eq!(
            matcher("source.ip:203.0.113.9").expect("an address"),
            term(
                MatchField::SourceIp,
                MatchTest::Equals("203.0.113.9".into())
            )
        );
    }

    #[test]
    fn a_filter_the_engine_cannot_apply_is_refused() {
        for filter in [
            "status:open",
            "title:scan",
            "scan",
            "raised_at>2026-01-01",
            "rule:a AND assignee:someone",
            "",
        ] {
            assert!(matcher(filter).is_err(), "{filter}");
        }
    }
}
