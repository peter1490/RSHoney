//! Replacing the whole editable configuration (rules, routes, suppressions, windows) from
//! one versioned document, without losing what the engine knows.

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use super::Engine;
use crate::alert::AlertAction;
use crate::config::{EngineConfig, MAX_CONFIG_BYTES};
use crate::error::{LoadError, LoadIssue};
use crate::route::{DestinationSpec, Router};
use crate::rule::{MAX_PACK_BYTES, RulePack};
use crate::suppress::{MaintenanceSpec, MuteSpec, SuppressionListSpec, Suppressor};
use crate::time::Timestamp;

/// Largest configuration document accepted.
pub const MAX_DOCUMENT_BYTES: usize = MAX_CONFIG_BYTES + MAX_PACK_BYTES;
/// Longest version label.
const MAX_VERSION_BYTES: usize = 128;

fn version_label<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Label {
        Text(String),
        Number(u64),
    }
    Ok(match Label::deserialize(d)? {
        Label::Text(t) => t,
        Label::Number(n) => n.to_string(),
    })
}

/// The configuration an operator edits, as one document with a version. Every section is
/// mandatory, so that a section left out by mistake cannot empty it: write `mutes: []` to
/// have none.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigDocument {
    /// The caller's label of this configuration (a number or up to 128 characters).
    #[serde(deserialize_with = "version_label")]
    pub version: String,
    /// A rule pack, in the form of a pack file (see `RULES.md`).
    pub rules: Value,
    /// Routes: where alerts go.
    pub destinations: Vec<DestinationSpec>,
    /// Noise lists.
    pub suppression_lists: Vec<SuppressionListSpec>,
    /// Mutes.
    pub mutes: Vec<MuteSpec>,
    /// Maintenance windows.
    pub maintenance: Vec<MaintenanceSpec>,
}

impl ConfigDocument {
    /// Reads a document from YAML or JSON. The sections are checked by
    /// [`Engine::reload`] and [`Engine::check_config`].
    pub fn parse(src: &str) -> Result<ConfigDocument, LoadError> {
        if src.len() > MAX_DOCUMENT_BYTES {
            return Err(LoadError::TooLarge {
                size: src.len(),
                limit: MAX_DOCUMENT_BYTES,
            });
        }
        serde_yaml_ng::from_str(src).map_err(|e| {
            let at = e.location();
            LoadError::Syntax {
                line: at.as_ref().map(|l| l.line()),
                column: at.as_ref().map(|l| l.column()),
                message: e.to_string(),
            }
        })
    }
}

/// What a reload changed.
#[derive(Clone, Debug, PartialEq)]
pub struct ReloadReport {
    /// The version now in force.
    pub version: String,
    /// The version it replaced; `None` for the configuration the engine started with.
    pub previous: Option<String>,
    /// Rules with the same id, version and kind as before: their windows, sequences,
    /// absence clocks and counters are kept.
    pub rules_kept: usize,
    /// New rules, and rules whose version or kind changed: they start fresh.
    pub rules_started: usize,
    /// Rules that are gone.
    pub rules_removed: usize,
    /// Expired mutes and finished windows of the document, left out (`mute <id>`,
    /// `maintenance <id>`).
    pub skipped: Vec<String>,
    /// Mutes of the document that were left out because they are not valid, one issue each.
    /// Everything else took effect.
    pub rejected: Vec<LoadIssue>,
    /// To deliver: the alerts of removed rules closing, and the notifications that were
    /// held for removed destinations.
    pub actions: Vec<AlertAction>,
}

/// A validated document, ready to be swapped in.
struct Prepared {
    pack: RulePack,
    suppressor: Suppressor,
    router: Router,
    skipped: Vec<String>,
    rejected: Vec<LoadIssue>,
}

impl Engine {
    /// The version of the configuration document in force, `None` before the first
    /// successful [`Engine::reload`].
    pub fn active_version(&self) -> Option<&str> {
        self.active_version.as_deref()
    }

    /// Checks a whole document as [`Engine::reload`] would, changing nothing. Unlike a
    /// reload, which leaves an invalid mute out, this reports it as an error: it is meant
    /// for whoever is writing the document.
    pub fn check_config(&self, document: &ConfigDocument) -> Result<(), LoadError> {
        let prepared = self.prepare(document, self.now())?;
        if prepared.rejected.is_empty() {
            Ok(())
        } else {
            Err(LoadError::Invalid(prepared.rejected))
        }
    }

    /// Replaces rules, destinations, suppression lists, mutes and maintenance windows with
    /// those of `document`.
    ///
    /// The whole document is validated first: on error every problem is listed and the
    /// engine keeps the configuration, and version, it had. An invalid mute is no such
    /// error: it is left out and listed in [`ReloadReport::rejected`], since leaving a mute
    /// out can only show more. On success everything changes
    /// at once. Open alerts, the state of unchanged rules (see
    /// [`ReloadReport::rules_kept`]), suppression accounting, rate-limit windows, held
    /// digests and first-seen memory survive. The document is authoritative: mutes and
    /// windows added at run time, and rules switched with [`Engine::set_rule_enabled`], are
    /// replaced by what it says.
    pub fn reload(&mut self, document: &ConfigDocument) -> Result<ReloadReport, LoadError> {
        let now = self.now();
        let prepared = self.prepare(document, now)?;

        let identity = |pack: &RulePack| -> Vec<(String, u32, &'static str)> {
            pack.rules
                .iter()
                .map(|r| (r.id.clone(), r.version, r.kind.name()))
                .collect()
        };
        let before = identity(&self.pack);
        let after = identity(&prepared.pack);
        let rules_kept = after.iter().filter(|r| before.contains(r)).count();
        let rules_removed = before
            .iter()
            .filter(|(id, _, _)| !after.iter().any(|(other, _, _)| other == id))
            .count();

        let gone: Vec<String> = self
            .config
            .destinations
            .iter()
            .filter(|d| !document.destinations.iter().any(|n| n.name == d.name))
            .map(|d| d.name.clone())
            .collect();

        self.router = prepared.router;
        self.suppressor = prepared.suppressor;
        self.config.destinations.clone_from(&document.destinations);
        self.config
            .suppression_lists
            .clone_from(&document.suppression_lists);
        self.config.mutes.clone_from(&document.mutes);
        self.config.maintenance.clone_from(&document.maintenance);
        self.trim_reports();
        let previous = self.active_version.replace(document.version.clone());

        let mut actions = self.replace_rules(prepared.pack);
        for name in gone {
            if let Some(digest) = self.throttle.flush_destination(&name, now) {
                self.stats.digests = self.stats.digests.saturating_add(1);
                actions.push(AlertAction::Digest { digest });
            }
        }
        Ok(ReloadReport {
            version: document.version.clone(),
            previous,
            rules_kept,
            rules_started: after.len().saturating_sub(rules_kept),
            rules_removed,
            skipped: prepared.skipped,
            rejected: prepared.rejected,
            actions,
        })
    }

    fn prepare(&self, document: &ConfigDocument, now: Timestamp) -> Result<Prepared, LoadError> {
        let mut issues = Vec::new();
        if document.version.is_empty()
            || document.version.len() > MAX_VERSION_BYTES
            || document.version.chars().any(char::is_control)
        {
            issues.push(LoadIssue::new(
                "version",
                "must be 1 to 128 printable characters",
            ));
        }
        let pack = match RulePack::from_value(&document.rules) {
            Ok(pack) => Some(pack),
            Err(LoadError::Invalid(found)) => {
                issues.extend(found.into_iter().map(|mut i| {
                    i.location = format!("rules.{}", i.location);
                    i
                }));
                None
            }
            Err(e) => {
                issues.push(LoadIssue::new("rules", e.to_string()));
                None
            }
        };

        let config = &self.config;
        let mut suppressor = Suppressor::default();
        if let Err(e) = suppressor.set_scope(&config.scope_fields) {
            issues.push(e);
        }
        suppressor.adopt_reports(&self.suppressor);
        let mut skipped = Vec::new();
        let mut rejected = Vec::new();
        for (i, list) in document.suppression_lists.iter().enumerate() {
            if let Err(e) = suppressor.add_list(list.clone(), &format!("suppression_lists[{i}]")) {
                issues.push(e);
            }
        }
        for (i, mute) in document.mutes.iter().enumerate() {
            // A document outlives the mutes in it: one that ran out is not a mistake.
            if mute.expires_at <= now {
                skipped.push(format!("mute {}", mute.id));
            } else if let Err(e) = suppressor.add_mute(
                mute.clone(),
                now,
                config.max_mute,
                config.mute_clock_tolerance,
                &format!("mutes[{i}]"),
            ) {
                rejected.push(e);
            }
        }
        for (i, window) in document.maintenance.iter().enumerate() {
            if window.end > window.start && window.finished_at(now) {
                skipped.push(format!("maintenance {}", window.id));
            } else if let Err(e) =
                suppressor.add_maintenance(window.clone(), now, &format!("maintenance[{i}]"))
            {
                issues.push(e);
            }
        }
        let router = match Router::new(&document.destinations) {
            Ok(router) => Some(router),
            Err(e) => {
                issues.push(e);
                None
            }
        };
        match (pack, router) {
            (Some(pack), Some(router)) if issues.is_empty() => Ok(Prepared {
                pack,
                suppressor,
                router,
                skipped,
                rejected,
            }),
            _ => {
                issues.extend(rejected);
                Err(LoadError::Invalid(issues))
            }
        }
    }
}

impl ConfigDocument {
    /// The document holding `pack` (in its JSON or YAML form) and the editable sections of
    /// `config`: a starting point for the first version.
    pub fn from_config(version: impl Into<String>, rules: Value, config: &EngineConfig) -> Self {
        Self {
            version: version.into(),
            rules,
            destinations: config.destinations.clone(),
            suppression_lists: config.suppression_lists.clone(),
            mutes: config.mutes.clone(),
            maintenance: config.maintenance.clone(),
        }
    }
}
