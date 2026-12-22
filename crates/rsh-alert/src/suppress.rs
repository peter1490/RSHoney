//! Suppression: noise lists, mutes and maintenance windows, with full accounting.
//!
//! A suppressed firing never opens or updates an alert, but it is counted per suppression
//! and per rule, and a bounded sample of what was hidden is kept, so the console can answer
//! "what did this mute hide?".

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::alert::{Severity, SuppressedFiring, SuppressionRef};
use crate::calendar::CalendarSpec;
use crate::condition::{Condition, EvalCtx};
use crate::error::LoadIssue;
use crate::path::FieldPath;
use crate::time::{Millis, Timestamp};

/// Kind of a noise list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListKind {
    /// Our own scanners and tools (docs/06 §4.4: tagged, suppressed).
    OwnTooling,
    /// Known research scanners (docs/06 §4.4: informational, collapsed).
    KnownScanner,
}

impl ListKind {
    fn as_str(self) -> &'static str {
        match self {
            ListKind::OwnTooling => "own_tooling",
            ListKind::KnownScanner => "known_scanner",
        }
    }
}

/// A noise list: firings whose triggering event matches `when` are suppressed, up to
/// `max_severity`, except for the rules in `except_rules`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuppressionListSpec {
    /// Identifier.
    pub id: String,
    /// Kind.
    pub kind: ListKind,
    /// Why the list exists.
    pub reason: String,
    /// Match on fields set by the enrichment stage (condition language).
    pub when: Value,
    /// Most severe firing the list may hide. Default `high`: a list never hides a critical.
    #[serde(default = "default_list_cap")]
    pub max_severity: Severity,
    /// Rules the list never hides.
    #[serde(default)]
    pub except_rules: Vec<String>,
}

fn default_list_cap() -> Severity {
    Severity::High
}

/// Scope of a mute.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum MuteScope {
    /// Every rule.
    Global,
    /// The named rules.
    Rules(Vec<String>),
}

/// A mute: hides firings in scope (optionally only those matching `when`) until it expires.
/// A reason and an expiry are mandatory.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MuteSpec {
    /// Identifier.
    pub id: String,
    /// Why (mandatory, non-empty).
    pub reason: String,
    /// Who created it.
    #[serde(default)]
    pub created_by: Option<String>,
    /// Scope.
    // Without this, YAML would only take `!rules [..]`, not `{ rules: [..] }`.
    #[serde(with = "serde_yaml_ng::with::singleton_map")]
    pub scope: MuteScope,
    /// Optional extra condition on the triggering event.
    #[serde(default)]
    pub when: Option<Value>,
    /// Start (default: immediately).
    #[serde(default)]
    pub starts_at: Option<Timestamp>,
    /// Expiry (mandatory).
    pub expires_at: Timestamp,
    /// Most severe firing hidden (default: all).
    #[serde(default)]
    pub max_severity: Option<Severity>,
    /// A silent mute hides nothing: the firing raises and updates its alert, which is marked
    /// [`crate::Alert::silenced`] and notifies no destination.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub silent: bool,
}

/// Whether the mute `s` covers a firing of `rule_id` now.
fn mute_covers(
    s: &MuteSpec,
    cond: Option<&Condition>,
    rule_id: &str,
    severity: Severity,
    doc: &Value,
    ctx: &EvalCtx,
    now: Timestamp,
) -> bool {
    if now >= s.expires_at || s.starts_at.is_some_and(|st| now < st) {
        return false;
    }
    if s.max_severity.is_some_and(|m| severity > m) {
        return false;
    }
    let in_scope = match &s.scope {
        MuteScope::Global => true,
        MuteScope::Rules(r) => r.iter().any(|x| x == rule_id),
    };
    in_scope && cond.is_none_or(|c| c.eval(doc, ctx))
}

/// A maintenance window over decoys, sensors or sensor groups.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceSpec {
    /// Identifier.
    pub id: String,
    /// Why (mandatory, non-empty).
    pub reason: String,
    /// Decoy identifiers.
    #[serde(default)]
    pub decoys: Vec<String>,
    /// Sensor identifiers.
    #[serde(default)]
    pub sensors: Vec<String>,
    /// Sensor group names.
    #[serde(default)]
    pub sensor_groups: Vec<String>,
    /// Optional extra condition on the triggering event (also a scope on its own).
    #[serde(default)]
    pub when: Option<Value>,
    /// First start.
    pub start: Timestamp,
    /// First end.
    pub end: Timestamp,
    /// Repeat the window every this long (for example `7d`).
    #[serde(default)]
    pub repeat_every: Option<Millis>,
    /// No occurrence starts at or after this instant (mandatory with `repeat_every`).
    #[serde(default)]
    pub until: Option<Timestamp>,
    /// Most severe firing hidden (default: all).
    #[serde(default)]
    pub max_severity: Option<Severity>,
    /// Calendar recurrence ("first Sunday of the month, 02:00 for 3h"). With a calendar,
    /// `start` and `end` delimit the period in which occurrences may start, and
    /// `repeat_every` / `until` must be absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calendar: Option<CalendarSpec>,
}

impl MaintenanceSpec {
    /// True when `now` falls inside an occurrence.
    pub fn active_at(&self, now: Timestamp) -> bool {
        if let Some(c) = &self.calendar {
            return c.occurrence_at(now, self.start, self.end).is_some();
        }
        let len = self.end.since(self.start).0;
        if len <= 0 || now < self.start {
            return false;
        }
        match self.repeat_every {
            None => now < self.end,
            Some(every) if every.0 > 0 => {
                if self.until.is_some_and(|u| now >= u.plus(Millis(len))) {
                    return false;
                }
                let since = now.since(self.start).0;
                let occ_start = self.start.plus(Millis(since - since.rem_euclid(every.0)));
                if self.until.is_some_and(|u| occ_start >= u) {
                    return false;
                }
                since.rem_euclid(every.0) < len
            }
            Some(_) => now < self.end,
        }
    }

    /// The next occurrence (start, end) that is active at or starts after `now`, if any
    /// (calendar windows search at most 400 days ahead).
    pub fn next_occurrence(&self, now: Timestamp) -> Option<(Timestamp, Timestamp)> {
        if let Some(c) = &self.calendar {
            if let Some(o) = c.occurrence_at(now, self.start, self.end) {
                return Some(o);
            }
            return c.next_occurrence(now.max(self.start), self.end, 400);
        }
        let len = self.end.since(self.start);
        if len.0 <= 0 {
            return None;
        }
        match self.repeat_every {
            Some(every) if every.0 > 0 => {
                let first = if now <= self.start {
                    self.start
                } else {
                    let since = now.since(self.start).0;
                    let occ = self.start.plus(Millis(since - since.rem_euclid(every.0)));
                    if now < occ.plus(len) {
                        occ
                    } else {
                        occ.plus(every)
                    }
                };
                if self.until.is_some_and(|u| first >= u) {
                    return None;
                }
                Some((first, first.plus(len)))
            }
            _ => (now < self.end).then_some((self.start, self.end)),
        }
    }

    /// True when no occurrence can be active at or after `now`.
    pub fn finished_at(&self, now: Timestamp) -> bool {
        if let Some(c) = &self.calendar {
            return now >= self.end.plus(c.duration);
        }
        match (self.repeat_every, self.until) {
            (None, _) => now >= self.end,
            (Some(_), Some(u)) => now >= u.plus(self.end.since(self.start)),
            (Some(_), None) => false,
        }
    }
}

/// Paths used to scope maintenance windows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ScopeFields {
    /// Decoy identifier.
    pub decoy: String,
    /// Sensor identifier.
    pub sensor: String,
    /// Sensor group name.
    pub sensor_group: String,
}

impl Default for ScopeFields {
    fn default() -> Self {
        Self {
            decoy: "rshoney.decoy.id".into(),
            sensor: "rshoney.sensor.id".into(),
            sensor_group: "rshoney.sensor.group".into(),
        }
    }
}

/// Accounting for one suppression.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SuppressionReport {
    /// `own_tooling`, `known_scanner`, `maintenance` or `mute`.
    pub kind: String,
    /// Identifier.
    pub id: String,
    /// Reason given.
    pub reason: String,
    /// Still in force.
    pub active: bool,
    /// Expiry, for mutes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    /// Firings hidden.
    pub count: u64,
    /// First firing hidden.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first: Option<Timestamp>,
    /// Latest firing hidden.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last: Option<Timestamp>,
    /// Firings hidden per rule.
    pub by_rule: BTreeMap<String, u64>,
    /// Firings hidden per severity.
    pub by_severity: BTreeMap<Severity, u64>,
    /// The most recent hidden firings.
    pub samples: VecDeque<SuppressedFiring>,
}

/// Compiled suppression configuration plus accounting.
#[derive(Debug, Default)]
pub(crate) struct Suppressor {
    lists: Vec<(SuppressionListSpec, Condition)>,
    mutes: Vec<(MuteSpec, Option<Condition>)>,
    maintenance: Vec<(MaintenanceSpec, Option<Condition>)>,
    scope: Option<(FieldPath, FieldPath, FieldPath)>,
    pub reports: BTreeMap<(String, String), SuppressionReport>,
}

/// Rejection of a suppression spec.
pub(crate) fn validate_reason(reason: &str, loc: &str) -> Result<(), LoadIssue> {
    if reason.trim().is_empty() {
        return Err(LoadIssue::new(loc, "a reason is mandatory"));
    }
    if reason.len() > 1_024 {
        return Err(LoadIssue::new(loc, "reason longer than 1024 bytes"));
    }
    Ok(())
}

fn validate_id(id: &str, loc: &str) -> Result<(), LoadIssue> {
    if id.trim().is_empty() || id.len() > 128 || id.chars().any(char::is_control) {
        return Err(LoadIssue::new(
            loc,
            "identifier must be 1 to 128 printable characters",
        ));
    }
    Ok(())
}

impl Suppressor {
    pub fn set_scope(&mut self, f: &ScopeFields) -> Result<(), LoadIssue> {
        let p = |s: &str, k: &str| {
            FieldPath::parse(s).map_err(|m| LoadIssue::new(format!("scope_fields.{k}"), m))
        };
        self.scope = Some((
            p(&f.decoy, "decoy")?,
            p(&f.sensor, "sensor")?,
            p(&f.sensor_group, "sensor_group")?,
        ));
        Ok(())
    }

    /// Takes over the accounting of the suppressor this one replaces: every report stays,
    /// inactive until its suppression is added again.
    pub fn adopt_reports(&mut self, old: &Suppressor) {
        self.reports = old.reports.clone();
        for report in self.reports.values_mut() {
            report.active = false;
        }
    }

    /// Marks active the reports of the suppressions in force, and only those.
    pub fn refresh_active(&mut self) {
        let lists: Vec<(String, String)> = self
            .lists
            .iter()
            .map(|(s, _)| (s.kind.as_str().to_owned(), s.id.clone()))
            .collect();
        for ((kind, id), report) in &mut self.reports {
            report.active = match kind.as_str() {
                "mute" => self.mutes.iter().any(|(s, _)| &s.id == id),
                "maintenance" => self.maintenance.iter().any(|(s, _)| &s.id == id),
                _ => lists.iter().any(|(k, i)| k == kind && i == id),
            };
        }
    }

    pub fn add_list(&mut self, spec: SuppressionListSpec, loc: &str) -> Result<(), LoadIssue> {
        validate_id(&spec.id, &format!("{loc}.id"))?;
        validate_reason(&spec.reason, &format!("{loc}.reason"))?;
        if self.lists.iter().any(|(s, _)| s.id == spec.id) {
            return Err(LoadIssue::new(
                format!("{loc}.id"),
                format!("duplicate list id {:?}", spec.id),
            ));
        }
        let cond = Condition::compile(&spec.when, &format!("{loc}.when"))?;
        self.report_entry(spec.kind.as_str(), &spec.id, &spec.reason, None)
            .active = true;
        self.lists.push((spec, cond));
        Ok(())
    }

    pub fn add_mute(
        &mut self,
        spec: MuteSpec,
        now: Timestamp,
        max: Millis,
        tolerance: Millis,
        loc: &str,
    ) -> Result<(), LoadIssue> {
        validate_id(&spec.id, &format!("{loc}.id"))?;
        validate_reason(&spec.reason, &format!("{loc}.reason"))?;
        if self.mutes.iter().any(|(s, _)| s.id == spec.id) {
            return Err(LoadIssue::new(
                format!("{loc}.id"),
                format!("duplicate mute id {:?}", spec.id),
            ));
        }
        if spec.expires_at <= now {
            return Err(LoadIssue::new(
                format!("{loc}.expires_at"),
                "expiry must be in the future",
            ));
        }
        let start = spec.starts_at.unwrap_or(now).max(now);
        if spec.expires_at.since(start) > max.plus(tolerance) {
            return Err(LoadIssue::new(
                format!("{loc}.expires_at"),
                format!("a mute may last at most {max}"),
            ));
        }
        if let MuteScope::Rules(r) = &spec.scope
            && r.is_empty()
        {
            return Err(LoadIssue::new(
                format!("{loc}.scope"),
                "list at least one rule, or use global",
            ));
        }
        let cond = match &spec.when {
            Some(w) => Some(Condition::compile(w, &format!("{loc}.when"))?),
            None => None,
        };
        let r = self.report_entry("mute", &spec.id, &spec.reason, Some(spec.expires_at));
        r.active = true;
        r.expires_at = Some(spec.expires_at);
        self.mutes.push((spec, cond));
        Ok(())
    }

    pub fn add_maintenance(
        &mut self,
        spec: MaintenanceSpec,
        now: Timestamp,
        loc: &str,
    ) -> Result<(), LoadIssue> {
        validate_id(&spec.id, &format!("{loc}.id"))?;
        validate_reason(&spec.reason, &format!("{loc}.reason"))?;
        if self.maintenance.iter().any(|(s, _)| s.id == spec.id) {
            return Err(LoadIssue::new(
                format!("{loc}.id"),
                format!("duplicate window id {:?}", spec.id),
            ));
        }
        if spec.end <= spec.start {
            return Err(LoadIssue::new(
                format!("{loc}.end"),
                "end must be after start",
            ));
        }
        if spec.decoys.is_empty()
            && spec.sensors.is_empty()
            && spec.sensor_groups.is_empty()
            && spec.when.is_none()
        {
            return Err(LoadIssue::new(
                loc,
                "a maintenance window needs decoys, sensors, sensor_groups or when (use a mute for everything)",
            ));
        }
        if let Some(c) = &spec.calendar {
            if spec.repeat_every.is_some() || spec.until.is_some() {
                return Err(LoadIssue::new(
                    format!("{loc}.calendar"),
                    "a calendar window uses start and end as its period; drop repeat_every and until",
                ));
            }
            c.validate(&format!("{loc}.calendar"))?;
        }
        match spec.repeat_every {
            Some(e) if e.0 < 60_000 => {
                return Err(LoadIssue::new(
                    format!("{loc}.repeat_every"),
                    "must be at least 1m",
                ));
            }
            Some(e) if e < spec.end.since(spec.start) => {
                return Err(LoadIssue::new(
                    format!("{loc}.repeat_every"),
                    "occurrences would overlap",
                ));
            }
            Some(_) if spec.until.is_none() => {
                return Err(LoadIssue::new(
                    format!("{loc}.until"),
                    "a repeating window needs `until`",
                ));
            }
            _ => {}
        }
        if spec.finished_at(now) {
            return Err(LoadIssue::new(
                format!("{loc}.end"),
                "the window is already over",
            ));
        }
        let cond = match &spec.when {
            Some(w) => Some(Condition::compile(w, &format!("{loc}.when"))?),
            None => None,
        };
        let r = self.report_entry("maintenance", &spec.id, &spec.reason, None);
        r.active = true;
        self.maintenance.push((spec, cond));
        Ok(())
    }

    pub fn remove_mute(&mut self, id: &str) -> bool {
        let before = self.mutes.len();
        self.mutes.retain(|(s, _)| s.id != id);
        if let Some(r) = self.reports.get_mut(&("mute".to_owned(), id.to_owned())) {
            r.active = false;
        }
        self.mutes.len() != before
    }

    pub fn remove_maintenance(&mut self, id: &str) -> bool {
        let before = self.maintenance.len();
        self.maintenance.retain(|(s, _)| s.id != id);
        if let Some(r) = self
            .reports
            .get_mut(&("maintenance".to_owned(), id.to_owned()))
        {
            r.active = false;
        }
        self.maintenance.len() != before
    }

    pub fn mutes(&self) -> Vec<MuteSpec> {
        self.mutes.iter().map(|(s, _)| s.clone()).collect()
    }

    pub fn maintenance(&self) -> Vec<MaintenanceSpec> {
        self.maintenance.iter().map(|(s, _)| s.clone()).collect()
    }

    /// Retires expired mutes and finished windows; their reports stay queryable.
    pub fn expire(&mut self, now: Timestamp) {
        let mut retired = Vec::new();
        self.mutes.retain(|(s, _)| {
            let keep = s.expires_at > now;
            if !keep {
                retired.push(("mute".to_owned(), s.id.clone()));
            }
            keep
        });
        self.maintenance.retain(|(s, _)| {
            let keep = !s.finished_at(now);
            if !keep {
                retired.push(("maintenance".to_owned(), s.id.clone()));
            }
            keep
        });
        for k in retired {
            if let Some(r) = self.reports.get_mut(&k) {
                r.active = false;
            }
        }
    }

    /// Every suppression that hides a firing of `rule_id` at `severity` triggered by `doc`.
    pub fn matches(
        &self,
        rule_id: &str,
        severity: Severity,
        doc: &Value,
        ctx: &EvalCtx,
        now: Timestamp,
    ) -> Vec<SuppressionRef> {
        let mut out = Vec::new();
        for (s, cond) in &self.lists {
            if severity <= s.max_severity
                && !s.except_rules.iter().any(|r| r == rule_id)
                && cond.eval(doc, ctx)
            {
                out.push(SuppressionRef {
                    kind: s.kind.as_str().to_owned(),
                    id: s.id.clone(),
                });
            }
        }
        for (s, cond) in &self.maintenance {
            if !s.active_at(now) || s.max_severity.is_some_and(|m| severity > m) {
                continue;
            }
            let in_scope = self.scope.as_ref().is_some_and(|(d, sn, sg)| {
                let hit = |p: &FieldPath, list: &[String]| {
                    !list.is_empty()
                        && p.resolve(doc, ctx.max_values)
                            .iter()
                            .any(|v| v.as_str().is_some_and(|x| list.iter().any(|l| l == x)))
                };
                hit(d, &s.decoys) || hit(sn, &s.sensors) || hit(sg, &s.sensor_groups)
            });
            let no_list = s.decoys.is_empty() && s.sensors.is_empty() && s.sensor_groups.is_empty();
            let cond_ok = cond.as_ref().map(|c| c.eval(doc, ctx));
            let hit = match cond_ok {
                // With lists, `when` narrows them; without lists, `when` is the scope.
                Some(c) => (in_scope || no_list) && c,
                None => in_scope,
            };
            if hit {
                out.push(SuppressionRef {
                    kind: "maintenance".into(),
                    id: s.id.clone(),
                });
            }
        }
        for (s, cond) in &self.mutes {
            if !s.silent && mute_covers(s, cond.as_ref(), rule_id, severity, doc, ctx, now) {
                out.push(SuppressionRef {
                    kind: "mute".into(),
                    id: s.id.clone(),
                });
            }
        }
        out
    }

    /// Whether a silent mute covers the firing: it is raised and notifies nobody.
    pub fn silences(
        &self,
        rule_id: &str,
        severity: Severity,
        doc: &Value,
        ctx: &EvalCtx,
        now: Timestamp,
    ) -> bool {
        self.mutes.iter().any(|(s, cond)| {
            s.silent && mute_covers(s, cond.as_ref(), rule_id, severity, doc, ctx, now)
        })
    }

    /// Records a hidden firing under every suppression that matched. Returns how many
    /// retired reports were forgotten to make room.
    pub fn record(
        &mut self,
        firing: &SuppressedFiring,
        max_samples: usize,
        max_reports: usize,
    ) -> u64 {
        let mut forgotten = 0u64;
        for r in &firing.by {
            if !self.reports.contains_key(&(r.kind.clone(), r.id.clone()))
                && self.reports.len() >= max_reports
            {
                forgotten = forgotten.saturating_add(self.trim(max_reports.saturating_sub(1)));
            }
            let rep = self.report_entry(&r.kind, &r.id, "", None);
            rep.count = rep.count.saturating_add(1);
            rep.first = Some(rep.first.map_or(firing.at, |f| f.min(firing.at)));
            rep.last = Some(rep.last.map_or(firing.at, |l| l.max(firing.at)));
            *rep.by_rule.entry(firing.rule_id.clone()).or_insert(0) += 1;
            *rep.by_severity.entry(firing.severity).or_insert(0) += 1;
            if max_samples > 0 {
                while rep.samples.len() >= max_samples {
                    rep.samples.pop_front();
                }
                rep.samples.push_back(firing.clone());
            }
        }
        forgotten
    }

    /// Forgets retired reports, those unused longest first, until at most `max` are left or
    /// only those of suppressions in force. Returns how many were forgotten.
    pub fn trim(&mut self, max: usize) -> u64 {
        let excess = self.reports.len().saturating_sub(max);
        if excess == 0 {
            return 0;
        }
        let mut retired: Vec<(Timestamp, (String, String))> = self
            .reports
            .iter()
            .filter(|(_, r)| !r.active)
            .map(|(k, r)| (r.last.unwrap_or_default(), k.clone()))
            .collect();
        retired.sort();
        let mut forgotten = 0u64;
        for (_, key) in retired.into_iter().take(excess) {
            if self.reports.remove(&key).is_some() {
                forgotten = forgotten.saturating_add(1);
            }
        }
        forgotten
    }

    fn report_entry(
        &mut self,
        kind: &str,
        id: &str,
        reason: &str,
        expires: Option<Timestamp>,
    ) -> &mut SuppressionReport {
        let r = self
            .reports
            .entry((kind.to_owned(), id.to_owned()))
            .or_insert_with(|| SuppressionReport {
                kind: kind.to_owned(),
                id: id.to_owned(),
                ..SuppressionReport::default()
            });
        if !reason.is_empty() {
            r.reason = reason.to_owned();
        }
        if expires.is_some() {
            r.expires_at = expires;
        }
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn win(start: i64, end: i64, every: Option<i64>, until: Option<i64>) -> MaintenanceSpec {
        MaintenanceSpec {
            id: "w".into(),
            reason: "r".into(),
            decoys: vec!["d".into()],
            sensors: vec![],
            sensor_groups: vec![],
            when: None,
            start: Timestamp(start),
            end: Timestamp(end),
            repeat_every: every.map(Millis),
            until: until.map(Timestamp),
            max_severity: None,
            calendar: None,
        }
    }

    #[test]
    fn one_off_window() {
        let w = win(100, 200, None, None);
        assert!(!w.active_at(Timestamp(99)));
        assert!(w.active_at(Timestamp(100)));
        assert!(w.active_at(Timestamp(199)));
        assert!(!w.active_at(Timestamp(200)));
        assert!(w.finished_at(Timestamp(200)));
    }

    #[test]
    fn repeating_window() {
        let w = win(100, 200, Some(1000), Some(3000));
        assert!(w.active_at(Timestamp(150)));
        assert!(!w.active_at(Timestamp(250)));
        assert!(w.active_at(Timestamp(1150)));
        assert!(w.active_at(Timestamp(2100)));
        assert!(!w.active_at(Timestamp(3100)));
        assert!(!w.finished_at(Timestamp(3050)));
        assert!(w.finished_at(Timestamp(3100)));
    }
}
