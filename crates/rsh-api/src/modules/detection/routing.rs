//! Where alerts go and what is hidden on purpose: notification routes (the `destinations` of
//! `rsh-alert`'s engine configuration), maintenance windows (its `maintenance`), and the
//! known-scanner list (its `known_scanner` suppression list, and an allow-list for blocking).

use std::net::IpAddr;
use std::sync::LazyLock;
use std::time::Duration;

use rsh_core::Timestamp;
use rsh_core::vocab::Severity;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::app::Ctx;
use crate::error::ApiError;
use crate::ids::{IntegrationId, KnownScannerId, MaintenanceWindowId, NotificationRouteId};
use crate::list::FieldSet;
use crate::macros::api_enum;
use crate::modules::shared::Resource;

use super::rules::parse_duration;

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
    /// Destination name in the alert engine (`siem`, `chat-soc`): 1–64 of `a-z 0-9 _ -`.
    pub name: String,
    /// Kind of destination.
    pub channel: RouteChannel,
    /// Integration holding the endpoint and its secrets (administration module).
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
    /// Enabled (default true).
    #[serde(default = "yes")]
    pub enabled: bool,
}

impl Resource for NotificationRoute {
    const KIND: &'static str = "notification_route";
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
    fn validate(&self, _ctx: &Ctx) -> Result<(), ApiError> {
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
        Ok(())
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
}

impl Resource for MaintenanceWindow {
    const KIND: &'static str = "maintenance_window";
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
    fn validate(&self, _ctx: &Ctx) -> Result<(), ApiError> {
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
    /// Parsed networks.
    pub fn parsed(&self) -> Vec<Cidr> {
        self.networks.iter().filter_map(|n| parse_cidr(n)).collect()
    }
}

impl Resource for KnownScanner {
    const KIND: &'static str = "known_scanner";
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
            let Some((ip, len)) = parse_cidr(n) else {
                return Err(ApiError::invalid_field(
                    format!("networks[{i}]"),
                    "an address or a network",
                ));
            };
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
