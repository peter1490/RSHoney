//! The engine configuration made of the worker's files and the console's records.
//!
//! **Precedence: the console over the files, per identifier.** A console rule replaces the
//! file's rule of the same id (a disabled one disables it), a console route the file's
//! destination of the same name. Everything else of both is kept: console rules and routes
//! are added, console suppressions and maintenance windows come beside the file's mutes and
//! windows, and the suppression lists stay the file's. Removing a console record brings the
//! file's back.

use std::collections::{BTreeMap, BTreeSet};

use rsh_alert::console::{destination_of, maintenance_of, mutes_of};
use rsh_alert::{
    ConfigDocument, DestinationSpec, EngineConfig, MaintenanceSpec, MuteSpec, RulePack, Timestamp,
};
use serde_json::{Value, json};

use super::ConsoleSnapshot;

/// A configuration ready for [`rsh_alert::Engine::reload`].
pub struct Built {
    /// The document.
    pub document: ConfigDocument,
    /// Console rule id → revision, for the console rules the document carries.
    pub rules: BTreeMap<String, u64>,
    /// The destinations the console has a route for.
    pub routes: BTreeSet<String>,
    /// Those of them whose route is disabled.
    pub disabled: BTreeSet<String>,
}

/// Longest refusal message, characters.
const MAX_MESSAGE: usize = 1000;

/// What an engine's refusal of a configuration says, bounded.
pub fn refusal_of(error: &rsh_alert::LoadError) -> String {
    let listed: Vec<String> = error
        .issues()
        .iter()
        .take(8)
        .map(|i| match &i.rule {
            Some(rule) => format!("rule {rule}: {}: {}", i.location, i.message),
            None => format!("{}: {}", i.location, i.message),
        })
        .collect();
    if listed.is_empty() {
        message(&[error.to_string()])
    } else {
        message(&listed)
    }
}

/// A bounded refusal message.
pub(super) fn message(parts: &[String]) -> String {
    let mut out = String::new();
    for p in parts {
        if !out.is_empty() {
            out.push_str("; ");
        }
        out.push_str(p);
        if out.len() > MAX_MESSAGE {
            break;
        }
    }
    out.chars().take(MAX_MESSAGE).collect()
}

fn pack_of(
    file_pack: Option<&Value>,
    snapshot: &ConsoleSnapshot,
) -> Result<(Value, BTreeMap<String, u64>), String> {
    let mut pack = file_pack.cloned().unwrap_or_else(|| {
        json!({"format": rsh_alert::rule::FORMAT_VERSION, "pack": "console", "version": 1,
               "rules": []})
    });
    let mut rules: Vec<Value> = pack
        .get("rules")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut at: BTreeMap<String, usize> = rules
        .iter()
        .enumerate()
        .filter_map(|(i, r)| Some((r.get("id")?.as_str()?.to_owned(), i)))
        .collect();
    let mut loaded = BTreeMap::new();
    for rule in &snapshot.rules {
        match at.get(&rule.id).and_then(|i| rules.get_mut(*i)) {
            Some(slot) => *slot = rule.spec.clone(),
            None => {
                at.insert(rule.id.clone(), rules.len());
                rules.push(rule.spec.clone());
            }
        }
        loaded.insert(rule.id.clone(), rule.revision);
    }
    let object = pack
        .as_object_mut()
        .ok_or_else(|| "the file pack is not an object".to_owned())?;
    object.insert("rules".into(), Value::Array(rules));
    Ok((pack, loaded))
}

/// Builds the document; `Err` says why the console's set is refused as a whole.
pub fn build(
    file_pack: Option<&Value>,
    engine: &EngineConfig,
    snapshot: &ConsoleSnapshot,
    now_ms: i64,
) -> Result<Built, String> {
    if !snapshot.problems.is_empty() {
        return Err(message(&snapshot.problems));
    }
    let (rules, loaded) = pack_of(file_pack, snapshot)?;
    let pack = RulePack::from_value(&rules).map_err(|e| refusal_of(&e))?;

    let mut destinations = engine.destinations.clone();
    for route in &snapshot.routes {
        let spec: DestinationSpec = serde_json::from_value(destination_of(&route.spec))
            .map_err(|e| message(&[format!("route {}: {e}", route.name)]))?;
        match destinations.iter_mut().find(|d| d.name == spec.name) {
            Some(slot) => *slot = spec,
            None => destinations.push(spec),
        }
    }

    let mut maintenance = engine.maintenance.clone();
    for window in &snapshot.windows {
        let spec: MaintenanceSpec =
            serde_json::from_value(maintenance_of(&window.spec, &window.id))
                .map_err(|e| message(&[format!("maintenance window {}: {e}", window.id)]))?;
        maintenance.push(spec);
    }

    let mut mutes = engine.mutes.clone();
    for s in &snapshot.suppressions {
        if !s.enabled || s.expires_at_ms <= now_ms {
            continue;
        }
        let covered = mutes_of(&s.matcher, &pack, &engine.entity_fields);
        let single = covered.len() == 1;
        for (n, (scope, when)) in covered.into_iter().enumerate() {
            mutes.push(MuteSpec {
                id: if single {
                    s.id.clone()
                } else {
                    format!("{}/{n}", s.id)
                },
                reason: s.reason.clone(),
                created_by: s.created_by.clone(),
                scope,
                when,
                starts_at: None,
                expires_at: Timestamp(s.expires_at_ms),
                max_severity: None,
                silent: s.silent,
            });
        }
    }

    let routes: BTreeSet<String> = snapshot.routes.iter().map(|r| r.name.clone()).collect();
    let disabled = destinations
        .iter()
        .filter(|d| !d.enabled && routes.contains(&d.name))
        .map(|d| d.name.clone())
        .collect();
    Ok(Built {
        document: ConfigDocument {
            version: format!("console-{}", snapshot.generation),
            rules,
            destinations,
            suppression_lists: engine.suppression_lists.clone(),
            mutes,
            maintenance,
        },
        rules: loaded,
        routes,
        disabled,
    })
}
