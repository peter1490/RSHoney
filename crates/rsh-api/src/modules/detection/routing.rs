//! Where alerts go and what is hidden on purpose: notification routes (the `destinations` of
//! `rsh-alert`'s engine configuration), maintenance windows (its `maintenance`), and the
//! known-scanner list (its `known_scanner` suppression list, and an allow-list for blocking).

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::LazyLock;
use std::time::Duration;

use rsh_base::BoxFuture;
use rsh_core::Timestamp;
use rsh_core::vocab::Severity;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::app::Ctx;
use crate::error::ApiError;
use crate::etag::ViewMeta;
use crate::ids::{IntegrationId, KnownScannerId, MaintenanceWindowId, NotificationRouteId};
use crate::list::{FieldSet, ListQuery};
use crate::macros::api_enum;
use crate::modules::shared::{Resource, Stored, repo_of};
use crate::store::Versioned;

use super::live::{LiveAlertConfig, enforced_of, refusal};
use super::rules::parse_duration;
use rsh_alert::console::values;

/// A network: address and prefix length.
pub type Cidr = (IpAddr, u8);

/// Parses `10.0.0.0/8`, `2001:db8::/32` or a bare address (a host network). IPv4-mapped IPv6
/// addresses become IPv4.
pub fn parse_cidr(s: &str) -> Option<Cidr> {
    let s = s.trim();
    if s.is_empty() || s.len() > 64 {
        return None;
    }
    let (addr, len) = match s.split_once('/') {
        Some((a, l)) => (a, Some(l)),
        None => (s, None),
    };
    let ip: IpAddr = addr.parse().ok()?;
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    };
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let len = match len {
        Some(l) if !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit()) && l.len() <= 3 => {
            l.parse::<u8>().ok()?
        }
        Some(_) => return None,
        None => max,
    };
    (len <= max).then_some((ip, len))
}

fn bits(ip: IpAddr) -> (u128, u8) {
    match ip {
        IpAddr::V4(a) => (u128::from(u32::from(a)), 32),
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => (u128::from(u32::from(v4)), 32),
            None => (u128::from(a), 128),
        },
    }
}

/// Whether `net` contains `ip` (IPv4-mapped addresses match IPv4 networks).
pub fn cidr_contains(net: Cidr, ip: IpAddr) -> bool {
    let (n, nw) = bits(net.0);
    let (a, aw) = bits(ip);
    if nw != aw {
        return false;
    }
    let len = u32::from(net.1.min(nw));
    if len == 0 {
        return true;
    }
    let shift = u32::from(nw) - len;
    n.checked_shr(shift) == a.checked_shr(shift)
}

/// Whether two networks overlap.
pub fn cidr_overlaps(a: Cidr, b: Cidr) -> bool {
    cidr_contains(a, b.0) || cidr_contains(b, a.0)
}

fn text_ok(s: &str, min: usize, max: usize) -> bool {
    let n = s.chars().count();
    n >= min && n <= max && !s.chars().any(char::is_control) && (min == 0 || !s.trim().is_empty())
}

fn ident_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic())
}

fn rule_id_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

// ---------------------------------------------------------------------------------------------
// Notification routes

api_enum! {
    /// Kind of destination.
    pub enum RouteChannel {
        /// SIEM intake.
        Siem => "siem",
        /// Syslog collector.
        Syslog => "syslog",
        /// Chat channel.
        Chat => "chat",
        /// E-mail.
        Email => "email",
        /// Paging service.
        Paging => "paging",
        /// Webhook subscription.
        Webhook => "webhook",
    }
}

api_enum! {
    /// Why an alert is notified (`notify_on` of `rsh-alert`).
    pub enum NotifyReason {
        /// The alert opened.
        Opened => "opened",
        /// A re-notification fell due.
        Renotified => "renotified",
        /// The alert changed.
        Updated => "updated",
        /// The alert closed.
        Closed => "closed",
    }
}

fn default_reasons() -> Vec<NotifyReason> {
    vec![NotifyReason::Opened, NotifyReason::Renotified]
}

fn yes() -> bool {
    true
}

/// A notification route.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NotificationRoute {
    /// Identifier (assigned when absent).
    #[serde(default)]
    pub id: Option<NotificationRouteId>,
    /// Destination name in the alert engine (`siem`, `chat-soc`): 1–64 of `a-z 0-9 _ -`. The
    /// workers need a destination of this name for alerts, of a kind `channel` can use.
    pub name: String,
    /// Kind of destination.
    pub channel: RouteChannel,
    /// Not used: the workers deliver through the destination of their own configuration that
    /// is called `name`, with its endpoint and secrets. A route that sets it is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integration: Option<IntegrationId>,
    /// Lowest severity sent.
    pub min_severity: Severity,
    /// Reasons notified (default opened, renotified).
    #[serde(default = "default_reasons")]
    pub notify_on: Vec<NotifyReason>,
    /// Only these rules (empty: all).
    #[serde(default)]
    pub rules: Vec<String>,
    /// Never these rules.
    #[serde(default)]
    pub exclude_rules: Vec<String>,
    /// Enabled (default true). A disabled route is not the same as none: its destination gets
    /// nothing at all while it is stored disabled.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// At most so many notifications per window (`rate_limit` of an `rsh-alert` destination);
    /// beyond, they are digested or dropped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<RouteRateLimit>,
    /// Hold notifications below a severity and release them together (`digest` of an
    /// `rsh-alert` destination).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<RouteDigest>,
}

/// A notification route as served.
#[derive(Debug, Serialize, JsonSchema)]
pub struct NotificationRouteView {
    /// Identifier.
    pub id: String,
    /// Specification.
    pub spec: NotificationRoute,
    /// Revision, entity tag, creation and change.
    pub meta: ViewMeta,
    /// Whether the running engines act on this route as stored: they have confirmed it since
    /// it was last written and, when it is enabled, they have a destination of its name.
    pub enforced: bool,
    /// Why the running engines refuse what the console holds, naming the record at fault
    /// (not necessarily this one). Until that record is fixed or deleted, nothing written
    /// since the last configuration they took is in force. Absent when they take it, or when
    /// nothing can say.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
    /// What a reader should know although every route was accepted: no alert destination is
    /// left enabled, so that nothing is notified. The same on every route. To be shown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

api_enum! {
    /// What happens to notifications beyond a rate limit (`overflow` of `rsh-alert`).
    pub enum RateOverflow {
        /// Folded into a digest released when the window ends.
        Digest => "digest",
        /// Dropped and counted.
        Drop => "drop",
    }
}

/// At most `max` notifications per `per` for one destination (`rsh-alert`'s `RateLimitSpec`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RouteRateLimit {
    /// Notifications allowed per window (at least 1).
    pub max: u32,
    /// Window length (`10m`, `1h`; at least `1s`).
    pub per: String,
    /// Beyond the limit (default `digest`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overflow: Option<RateOverflow>,
    /// Alerts at or above this severity are never rate limited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exempt_min_severity: Option<Severity>,
}

/// A digest schedule for one destination (`rsh-alert`'s `DigestSpec`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RouteDigest {
    /// Release held notifications this long after the first one was held (at least `1m`).
    pub every: String,
    /// Alerts at or above this severity are delivered at once (default: everything is
    /// digested).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub immediate_min_severity: Option<Severity>,
    /// Alerts listed per digest (1 to 1000, default 100).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_items: Option<u32>,
}

/// Validation through `rsh-alert`'s own loader: the value goes into an engine configuration
/// (`destinations` or `maintenance`, one entry) that `rsh_alert::Engine::with_config` must
/// accept. Every problem the engine reports is returned, its location relative to the entry.
fn engine_accepts(ctx: &Ctx, section: &str, entry: serde_json::Value) -> Result<(), ApiError> {
    let doc = serde_json::json!({ section: [entry] });
    let config: rsh_alert::EngineConfig = match serde_json::from_value(doc) {
        Ok(c) => c,
        Err(e) => {
            return Err(ApiError::invalid_field(
                "",
                crate::error::clip(&format!("not accepted by the alert engine: {e}"), 500),
            ));
        }
    };
    let prefix = format!("{section}[0]");
    match rsh_alert::Engine::with_config(
        rsh_alert::RulePack::default(),
        Box::new(rsh_alert::MemoryStateStore::default()),
        ctx.state.env().clone(),
        config,
    ) {
        Ok(_) => Ok(()),
        Err(rsh_alert::ConfigError::Load(e)) if !e.issues().is_empty() => {
            let problems = e.issues().iter().take(100).map(|i| {
                let loc = i
                    .location
                    .trim_start_matches("$.")
                    .trim_start_matches(prefix.as_str())
                    .trim_start_matches('.');
                crate::error::FieldProblem::new(
                    crate::error::Location::Body,
                    crate::error::clip(loc, 128),
                    crate::error::clip(&i.message, 500),
                )
            });
            Err(ApiError::new(crate::error::ErrorCode::ValidationFailed).fields(problems))
        }
        Err(e) => Err(ApiError::invalid_field(
            "",
            crate::error::clip(&e.to_string(), 500),
        )),
    }
}

impl NotificationRoute {
    /// The route as an `rsh-alert` destination (`DestinationSpec`'s serde form): the form
    /// the workers load it in.
    pub fn engine_destination(&self) -> serde_json::Value {
        rsh_alert::console::destination_of(&serde_json::to_value(self).unwrap_or_default())
    }
}

impl RouteChannel {
    /// Whether a workers' destination of sink kind `sink` carries this channel.
    fn delivers_through(self, sink: &str) -> bool {
        match self {
            RouteChannel::Siem => matches!(sink, "intake" | "syslog"),
            RouteChannel::Syslog => sink == "syslog",
            RouteChannel::Chat => sink == "chat",
            RouteChannel::Email => false,
            RouteChannel::Paging => sink == "paging",
            RouteChannel::Webhook => sink == "webhook",
        }
    }
}

/// Most routes looked through for one of the same name.
const MAX_ROUTES: usize = 1000;

impl Resource for NotificationRoute {
    const KIND: &'static str = "notification_route";
    fn enforced<'a>(
        ctx: &'a Ctx,
        items: &'a [(String, Versioned<Stored<Self>>)],
    ) -> BoxFuture<'a, Option<Vec<bool>>> {
        // A disabled route silences its destination, which needs no destination to work; an
        // enabled one notifies only through a destination the engines have.
        Box::pin(async move {
            Some(
                enforced_of(ctx, items, |l, r| {
                    !r.enabled || l.channels.contains_key(&r.name)
                })
                .await,
            )
        })
    }
    fn refused(ctx: &Ctx) -> BoxFuture<'_, Option<String>> {
        Box::pin(refusal(ctx))
    }
    const MAY_BE_NOT_CONFIGURED: bool = true;
    const WRITE_NOTE: &'static str = "Alerts are delivered by the workers, through the destination \
         of their configuration that has the route's name; from then on that destination gets \
         what the route asks for. An enabled route is refused while no running worker has such \
         a destination. A disabled route silences its destination, which gets nothing until \
         the route is enabled or deleted; while that leaves no alert destination enabled, every \
         route read or written says so in `warning`.";
    fn warning(ctx: &Ctx) -> BoxFuture<'_, Option<String>> {
        Box::pin(async move {
            // What cannot be read is not warned about.
            let loaded = ctx
                .port::<dyn LiveAlertConfig>()
                .ok()?
                .loaded()
                .await
                .ok()??;
            if loaded.channels.is_empty() {
                return None;
            }
            let routes = repo_of::<Self>(ctx)
                .ok()?
                .list(&ListQuery::all(Self::fields(), MAX_ROUTES))
                .await
                .ok()?;
            let silenced: BTreeSet<&str> = routes
                .items
                .iter()
                .filter(|(_, r)| !r.value.spec.enabled)
                .map(|(_, r)| r.value.spec.name.as_str())
                .collect();
            loaded
                .channels
                .keys()
                .all(|name| silenced.contains(name.as_str()))
                .then(|| {
                    "no destination receives alerts: every alert destination of the running \
                     workers has a disabled route. Enable or delete one."
                        .to_owned()
                })
        })
    }
    /// The route can be delivered: a destination of its name and kind exists in every running
    /// worker (a disabled route sends nothing and is not checked), and no other route has the
    /// name.
    fn check_reachable<'a>(&'a self, ctx: &'a Ctx) -> BoxFuture<'a, Result<(), ApiError>> {
        Box::pin(async move {
            if self.integration.is_some() {
                return Err(ApiError::invalid_field(
                    "integration",
                    "not used: the workers deliver through their own destination of this name",
                ));
            }
            if self.channel == RouteChannel::Email {
                return Err(ApiError::invalid_field(
                    "channel",
                    "no component sends alerts by e-mail",
                ));
            }
            let routes = repo_of::<Self>(ctx)?
                .list(&ListQuery::all(Self::fields(), MAX_ROUTES))
                .await?;
            let key = self.key();
            if routes
                .items
                .iter()
                .any(|(id, r)| *id != key && r.value.spec.name == self.name)
            {
                return Err(ApiError::invalid_field(
                    "name",
                    "another route has this name",
                ));
            }
            if !self.enabled {
                return Ok(());
            }
            let loaded = ctx.port::<dyn LiveAlertConfig>()?.loaded().await?;
            match loaded.as_ref().and_then(|l| l.channels.get(&self.name)) {
                None => Err(ApiError::invalid_field(
                    "name",
                    "no running worker delivers alerts to a destination of this name",
                )),
                Some(sink) if !self.channel.delivers_through(sink) => Err(ApiError::invalid_field(
                    "channel",
                    format!("the workers' destination of this name is of kind `{sink}`"),
                )),
                Some(_) => Ok(()),
            }
        })
    }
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
                .keyword("name", "/spec/name", "Destination name.")
                .sortable()
                .enumeration(
                    "channel",
                    "/spec/channel",
                    "Kind of destination.",
                    crate::enum_values!(RouteChannel),
                )
                .sortable()
                .enumeration(
                    "min_severity",
                    "/spec/min_severity",
                    "Lowest severity sent.",
                    crate::enum_values!(Severity),
                )
                .sortable()
                .keyword("integration", "/spec/integration", "Integration.")
                .boolean("enabled", "/spec/enabled", "Enabled.")
                .date("created_at", "/meta/created_at", "Creation time.")
                .sortable()
                .time()
                .free_text("/spec/name")
                .build()
        });
        &SET
    }
    fn prepare_new(&mut self, ctx: &Ctx) {
        if self.id.is_none() {
            self.id = Some(NotificationRouteId::generate(ctx.env()));
        }
    }
    fn validate(&self, ctx: &Ctx) -> Result<(), ApiError> {
        if self.name.is_empty()
            || self.name.len() > 64
            || !self
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
        {
            return Err(ApiError::invalid_field(
                "name",
                "1 to 64 characters of a-z 0-9 _ -",
            ));
        }
        if self.notify_on.is_empty() || self.notify_on.len() > 4 {
            return Err(ApiError::invalid_field("notify_on", "1 to 4 reasons"));
        }
        for (field, list) in [
            ("rules", &self.rules),
            ("exclude_rules", &self.exclude_rules),
        ] {
            if list.len() > 256 || !list.iter().all(|r| rule_id_ok(r)) {
                return Err(ApiError::invalid_field(field, "at most 256 rule ids"));
            }
        }
        if let Some(r) = &self.rate_limit
            && r.per.len() > 32
        {
            return Err(ApiError::invalid_field(
                "rate_limit.per",
                "a duration (`10m`)",
            ));
        }
        if let Some(d) = &self.digest
            && d.every.len() > 32
        {
            return Err(ApiError::invalid_field("digest.every", "a duration (`1h`)"));
        }
        // The engine's own checks (rate limit and digest bounds, durations, names).
        engine_accepts(ctx, "destinations", self.engine_destination())
    }
}

// ---------------------------------------------------------------------------------------------
// Maintenance windows

/// Longest single window.
pub const MAX_WINDOW: Duration = Duration::from_secs(7 * 86_400);
/// Longest series of repeating windows.
pub const MAX_SERIES: Duration = Duration::from_secs(366 * 86_400);

/// A maintenance window (`maintenance` of `rsh-alert`): alerts from these decoys, sensors or
/// sensor groups are held back while it lasts, and counted.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceWindow {
    /// Identifier (assigned when absent).
    #[serde(default)]
    pub id: Option<MaintenanceWindowId>,
    /// Why (1–1000 characters).
    pub reason: String,
    /// Decoys.
    #[serde(default)]
    pub decoys: Vec<String>,
    /// Sensors.
    #[serde(default)]
    pub sensors: Vec<String>,
    /// Sensor groups.
    #[serde(default)]
    pub sensor_groups: Vec<String>,
    /// Start.
    pub start: Timestamp,
    /// End (after the start, at most 7 days later).
    pub end: Timestamp,
    /// Repeat interval (`7d`); requires `until`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat_every: Option<String>,
    /// Last repetition starts before this (at most 366 days after the start).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<Timestamp>,
    /// Most severe firing held back (default: every severity).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_severity: Option<Severity>,
    /// Calendar recurrence (`rsh-alert`'s `calendar`: "first Sunday of the month, 02:00 for
    /// 3h"). With a calendar, `start` and `end` delimit the period in which occurrences may
    /// start (at most 366 days) and `repeat_every` / `until` must be absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calendar: Option<MaintenanceCalendar>,
}

api_enum! {
    /// A day of the week.
    pub enum Weekday {
        /// Monday.
        Monday => "monday",
        /// Tuesday.
        Tuesday => "tuesday",
        /// Wednesday.
        Wednesday => "wednesday",
        /// Thursday.
        Thursday => "thursday",
        /// Friday.
        Friday => "friday",
        /// Saturday.
        Saturday => "saturday",
        /// Sunday.
        Sunday => "sunday",
    }
}

/// Calendar recurrence of a maintenance window (`rsh-alert`'s `CalendarSpec`). Empty
/// selectors match every value; an occurrence starts at `at` local time on each matching day.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceCalendar {
    /// Months, 1 to 12.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub months: Vec<u8>,
    /// Days of the month, 1 to 31, or -1 to -31 from the end (-1: the last day).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub days: Vec<i8>,
    /// Days of the week.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub weekdays: Vec<Weekday>,
    /// Which occurrence of the weekday in the month, 1 to 5 or -1 to -5 (needs `weekdays`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nth: Vec<i8>,
    /// Local start time, `HH:MM` or `HH:MM:SS`.
    pub at: String,
    /// Length of each occurrence (`3h`; 1m to 7d).
    pub duration: String,
    /// Fixed offset of local time from UTC, `+HH:MM` or `-HH:MM` (default `+00:00`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub utc_offset: Option<String>,
}

impl MaintenanceWindow {
    /// The window as an `rsh-alert` maintenance spec (`MaintenanceSpec`'s serde form): the
    /// form the workers load it in.
    pub fn engine_maintenance(&self) -> serde_json::Value {
        rsh_alert::console::maintenance_of(
            &serde_json::to_value(self).unwrap_or_default(),
            &self.key(),
        )
    }
}

impl Resource for MaintenanceWindow {
    const KIND: &'static str = "maintenance_window";
    fn enforced<'a>(
        ctx: &'a Ctx,
        items: &'a [(String, Versioned<Stored<Self>>)],
    ) -> BoxFuture<'a, Option<Vec<bool>>> {
        Box::pin(async move { Some(enforced_of(ctx, items, |_, _| true).await) })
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
                .keyword("decoy", "/spec/decoys", "Decoy.")
                .keyword("sensor", "/spec/sensors", "Sensor.")
                .keyword("sensor_group", "/spec/sensor_groups", "Sensor group.")
                .date("start", "/spec/start", "Start.")
                .sortable()
                .time()
                .date("end", "/spec/end", "End.")
                .sortable()
                .date("until", "/spec/until", "End of the series.")
                .keyword("created_by", "/meta/created_by", "Creator.")
                .date("created_at", "/meta/created_at", "Creation time.")
                .sortable()
                .free_text("/spec/reason")
                .build()
        });
        &SET
    }
    fn prepare_new(&mut self, ctx: &Ctx) {
        if self.id.is_none() {
            self.id = Some(MaintenanceWindowId::generate(ctx.env()));
        }
    }
    fn validate(&self, ctx: &Ctx) -> Result<(), ApiError> {
        self.validate_structure()?;
        // The engine's own checks (calendar selectors, times, offsets, overlap, over windows).
        let mut entry = self.engine_maintenance();
        if self.id.is_none() {
            entry["id"] = serde_json::Value::String("new".into());
        }
        engine_accepts(ctx, "maintenance", entry)
    }
}

impl MaintenanceWindow {
    /// The API's own bounds: targets, one window at most 7 days, a series or a calendar
    /// period at most 366 days.
    fn validate_structure(&self) -> Result<(), ApiError> {
        if !text_ok(&self.reason, 1, 1000) {
            return Err(ApiError::invalid_field("reason", "1 to 1000 characters"));
        }
        let targets = self.decoys.len() + self.sensors.len() + self.sensor_groups.len();
        if targets == 0 || targets > 256 {
            return Err(ApiError::invalid_field(
                "decoys",
                "1 to 256 decoys, sensors or sensor groups",
            ));
        }
        if !self
            .decoys
            .iter()
            .chain(&self.sensors)
            .chain(&self.sensor_groups)
            .all(|s| ident_ok(s))
        {
            return Err(ApiError::invalid_field(
                "decoys",
                "identifiers of 1 to 128 visible characters",
            ));
        }
        if let Some(c) = &self.calendar {
            if self.repeat_every.is_some() || self.until.is_some() {
                return Err(ApiError::invalid_field(
                    "calendar",
                    "a calendar window uses start and end as its period; drop repeat_every and \
                     until",
                ));
            }
            if c.at.len() > 8
                || c.duration.len() > 32
                || c.utc_offset.as_ref().is_some_and(|o| o.len() > 8)
            {
                return Err(ApiError::invalid_field(
                    "calendar",
                    "malformed time, duration or offset",
                ));
            }
            if c.months.len() > 12 || c.days.len() > 62 || c.weekdays.len() > 7 || c.nth.len() > 10
            {
                return Err(ApiError::invalid_field(
                    "calendar",
                    "too many selector entries",
                ));
            }
            return match self.end.duration_since(self.start) {
                Some(d) if !d.is_zero() && d <= MAX_SERIES => Ok(()),
                _ => Err(ApiError::invalid_field(
                    "end",
                    "after the start, a period of at most 366 days",
                )),
            };
        }
        match self.end.duration_since(self.start) {
            Some(d) if !d.is_zero() && d <= MAX_WINDOW => {}
            _ => {
                return Err(ApiError::invalid_field(
                    "end",
                    "after the start, at most 7 days later",
                ));
            }
        }
        match (&self.repeat_every, self.until) {
            (None, None) => Ok(()),
            (Some(r), Some(until)) => {
                let every = parse_duration(r)
                    .ok_or_else(|| ApiError::invalid_field("repeat_every", "a duration (`7d`)"))?;
                let len = self.end.duration_since(self.start).unwrap_or_default();
                if every <= len {
                    return Err(ApiError::invalid_field(
                        "repeat_every",
                        "longer than the window",
                    ));
                }
                match until.duration_since(self.start) {
                    Some(d) if !d.is_zero() && d <= MAX_SERIES => Ok(()),
                    _ => Err(ApiError::invalid_field(
                        "until",
                        "after the start, at most 366 days later",
                    )),
                }
            }
            (Some(_), None) => Err(ApiError::invalid_field(
                "until",
                "required with `repeat_every`",
            )),
            (None, Some(_)) => Err(ApiError::invalid_field(
                "repeat_every",
                "required with `until`",
            )),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Known scanners

/// Shortest IPv4 prefix a known-scanner network may have.
pub const MIN_PREFIX_V4: u8 = 16;
/// Shortest IPv6 prefix a known-scanner network may have.
pub const MIN_PREFIX_V6: u8 = 32;

/// A known research scanner: its traffic is collapsed into informational alerts and it is
/// never published to a blocking feed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KnownScanner {
    /// Identifier (assigned when absent).
    #[serde(default)]
    pub id: Option<KnownScannerId>,
    /// Organisation name (1–200 characters).
    pub name: String,
    /// Networks (`192.0.2.0/24`, `2001:db8::/48`, or addresses); IPv4 at least /16, IPv6 at
    /// least /32.
    pub networks: Vec<String>,
    /// Why it is listed (1–1000 characters).
    pub reason: String,
    /// Where the ranges are published (https URL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// Expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
}

impl KnownScanner {
    /// The networks, as the workers read them: both readings of an IPv4-mapped value stored
    /// before such a value was refused.
    pub fn parsed(&self) -> Vec<Cidr> {
        self.networks
            .iter()
            .flat_map(|n| listed_networks(n))
            .collect()
    }

    /// Whether what it lists is not wholly known: a network that cannot be read, or none. It
    /// might then list any address.
    pub fn unreadable(&self) -> bool {
        self.networks.is_empty() || self.networks.iter().any(|n| values::covered(n).is_none())
    }
}

/// The networks a stored value of the lists covers ([`rsh_alert::console::values::covered`]);
/// none when it cannot be told.
pub fn listed_networks(value: &str) -> Vec<Cidr> {
    values::covered(value)
        .unwrap_or_default()
        .into_iter()
        .map(|n| (n.addr, n.prefix))
        .collect()
}

impl Resource for KnownScanner {
    const WRITE_NOTE: &'static str = "Workers on the same state store read it within one \
        reload (their `store.console` settings): sessions from these networks are labelled as \
        a research scanner's, the engine's default `known-scanners` suppression list hides \
        their alerts up to `high`, and none of their addresses is published to a blocking \
        feed. `block_source` refuses the source.";
    const KIND: &'static str = "known_scanner";
    fn enforced<'a>(
        ctx: &'a Ctx,
        items: &'a [(String, Versioned<Stored<Self>>)],
    ) -> BoxFuture<'a, Option<Vec<bool>>> {
        Box::pin(async move {
            let now = ctx.now();
            Some(
                enforced_of(ctx, items, |l, s| {
                    // The workers keep the scanners they had when they cannot read the list.
                    !s.unreadable()
                        && s.expires_at.is_none_or(|t| t > now)
                        && !l
                            .lists_refused
                            .as_deref()
                            .is_some_and(|why| why.contains(Self::KIND))
                })
                .await,
            )
        })
    }
    const LIMIT: Option<usize> = Some(values::MAX_LIST_ENTRIES);
    fn canonicalise(&mut self) {
        for n in &mut self.networks {
            if let Ok(read) = values::network(n) {
                *n = read.to_string();
            }
        }
    }
    fn refused(ctx: &Ctx) -> BoxFuture<'_, Option<String>> {
        Box::pin(refusal(ctx))
    }
    fn key(&self) -> String {
        self.id.map(|i| i.to_string()).unwrap_or_default()
    }
    fn fields() -> &'static FieldSet {
        static SET: LazyLock<FieldSet> = LazyLock::new(|| {
            FieldSet::builder("/spec/id")
                .keyword("id", "/spec/id", "Identifier.")
                .text("name", "/spec/name", "Organisation.")
                .sortable()
                .keyword("network", "/spec/networks", "Network.")
                .date("expires_at", "/spec/expires_at", "Expiry.")
                .sortable()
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
            self.id = Some(KnownScannerId::generate(ctx.env()));
        }
    }
    fn validate(&self, ctx: &Ctx) -> Result<(), ApiError> {
        if !text_ok(&self.name, 1, 200) {
            return Err(ApiError::invalid_field("name", "1 to 200 characters"));
        }
        if !text_ok(&self.reason, 1, 1000) {
            return Err(ApiError::invalid_field("reason", "1 to 1000 characters"));
        }
        if self.networks.is_empty() || self.networks.len() > 1024 {
            return Err(ApiError::invalid_field("networks", "1 to 1024 networks"));
        }
        for (i, n) in self.networks.iter().enumerate() {
            let read = values::network(n)
                .map_err(|e| ApiError::invalid_field(format!("networks[{i}]"), e.to_string()))?;
            let (ip, len) = (read.addr, read.prefix);
            let min = if ip.is_ipv4() {
                MIN_PREFIX_V4
            } else {
                MIN_PREFIX_V6
            };
            if len < min {
                return Err(ApiError::invalid_field(
                    format!("networks[{i}]"),
                    format!("too broad: at least /{min}"),
                ));
            }
        }
        if let Some(r) = &self.reference {
            let ok = r.len() <= 2048
                && reqwest::Url::parse(r).is_ok_and(|u| {
                    u.scheme() == "https" && u.username().is_empty() && u.password().is_none()
                });
            if !ok {
                return Err(ApiError::invalid_field(
                    "reference",
                    "an https URL without credentials",
                ));
            }
        }
        if self.expires_at.is_some_and(|e| e <= ctx.now()) {
            return Err(ApiError::invalid_field("expires_at", "in the future"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidrs() {
        let n = parse_cidr("203.0.113.0/24").unwrap();
        assert!(cidr_contains(n, "203.0.113.200".parse().unwrap()));
        assert!(!cidr_contains(n, "203.0.114.1".parse().unwrap()));
        assert!(cidr_contains(n, "::ffff:203.0.113.5".parse().unwrap()));
        assert!(cidr_contains(
            parse_cidr("0.0.0.0/0").unwrap(),
            "8.8.8.8".parse().unwrap()
        ));
        let v6 = parse_cidr("2001:db8::/32").unwrap();
        assert!(cidr_contains(v6, "2001:db8:1::1".parse().unwrap()));
        assert!(!cidr_contains(v6, "203.0.113.1".parse().unwrap()));
        assert_eq!(
            parse_cidr("192.0.2.1"),
            Some(("192.0.2.1".parse().unwrap(), 32))
        );
        for bad in [
            "",
            "10.0.0.0/33",
            "10.0.0.0/",
            "10.0.0.0/+1",
            "x/8",
            "::/129",
        ] {
            assert!(parse_cidr(bad).is_none(), "{bad}");
        }
        assert!(cidr_overlaps(
            parse_cidr("10.0.0.0/8").unwrap(),
            parse_cidr("10.1.0.0/16").unwrap()
        ));
    }
}
