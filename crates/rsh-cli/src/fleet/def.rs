//! The fleet definition: format, validation against the contract, JSON Schema, identifiers.
//!
//! ```yaml
//! version: 1
//! sensors:     [ <Sensor>, … ]          # key: id
//! farm_nodes:  [ <FarmNode>, … ]        # key: name
//! twin_pools:  [ <TwinPoolSpec>, … ]    # key: name
//! profiles:    [ <ProfileVersion>, … ]  # key: profile (`name@version`); `channel` is the target
//! worlds:      [ <WorldDefinition>, … ] # key: id (required here)
//! personas:    [ <Persona>, … ]         # key: id (required here)
//! decoys:      [ <Decoy>, … ]           # key: id; no `approvals`; `lifecycle` is the target state
//! campaigns:   [ <ApplyTemplate> + template, … ] # key: template and personas
//! honeytokens: [ <NewHoneytoken> + state, … ]    # key: name
//! ```
//!
//! Each object is the API's own schema (`components.schemas` of the contract), so the format
//! follows the contract. Members a definition leaves out are not managed: `apply` keeps the
//! API's value. A kind left out entirely is not touched, even with `--prune`.

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::{Map, Value, json};

use crate::contract::Contract;
use crate::exit::CliError;
use crate::output::sanitize::{sanitize, sanitize_clip};

/// Format version this CLI reads.
pub const VERSION: u64 = 1;
/// Largest definition file.
const MAX_FILE: u64 = 8 * 1024 * 1024;
/// Most objects of one kind.
const MAX_OBJECTS: usize = 10_000;

/// A kind of fleet object and the operations that manage it.
#[derive(Debug)]
pub struct Kind {
    /// Member of the definition (`sensors`).
    pub name: &'static str,
    /// Singular, for messages (`sensor`).
    pub singular: &'static str,
    /// Contract schema of one object.
    pub schema: &'static str,
    /// Member that identifies an object (its key in the API).
    pub key: &'static str,
    /// List operation.
    pub list: &'static str,
    /// Create operation.
    pub create: &'static str,
    /// Replace (or, for honeytokens, update) operation (`If-Match`); `None`: objects are never
    /// changed once created.
    pub replace: Option<&'static str>,
    /// Delete operation (`If-Match`); `None`: the API cannot delete this kind.
    pub delete: Option<&'static str>,
    /// Identifier prefix (`rsh fleet new-id`).
    pub id_prefix: Option<&'static str>,
}

impl Kind {
    /// Whether this is the decoy kind.
    pub fn is_decoy(&self) -> bool {
        self.name == "decoys"
    }

    /// Whether this is the profile-version kind (`channel` is a target state).
    pub fn is_profile(&self) -> bool {
        self.name == "profiles"
    }

    /// Whether this is the campaign kind (instances of campaign templates).
    pub fn is_campaign(&self) -> bool {
        self.name == "campaigns"
    }

    /// Whether this is the honeytoken kind (rows served flat, changed by `PATCH`).
    pub fn is_honeytoken(&self) -> bool {
        self.name == "honeytokens"
    }

    /// Whether this is the persona kind (account passwords are hidden from some keys).
    pub fn is_persona(&self) -> bool {
        self.name == "personas"
    }

    /// The operations this kind uses.
    pub fn operations(&self) -> impl Iterator<Item = &'static str> {
        [
            Some(self.list),
            Some(self.create),
            self.replace,
            self.delete,
        ]
        .into_iter()
        .flatten()
    }
}

/// Members of a honeytoken that `updateHoneytoken` changes.
pub const TOKEN_MUTABLE: [&str; 5] = ["name", "description", "campaign", "tags", "state"];
/// Honeytoken states a definition may ask for.
pub const TOKEN_STATES: [&str; 2] = ["active", "retired"];
/// Release channels in promotion order.
pub const CHANNELS: [&str; 3] = ["development", "canary", "fleet"];
/// Release channel of a withdrawn profile version.
pub const WITHDRAWN: &str = "withdrawn";

/// The kinds, in creation order (deletion runs in reverse).
pub static KINDS: [Kind; 9] = [
    Kind {
        name: "sensors",
        singular: "sensor",
        schema: "Sensor",
        key: "id",
        list: "listSensors",
        create: "createSensor",
        replace: Some("replaceSensor"),
        delete: Some("deleteSensor"),
        id_prefix: Some("sns"),
    },
    Kind {
        name: "farm_nodes",
        singular: "farm node",
        schema: "FarmNode",
        key: "name",
        list: "listFarmNodes",
        create: "createFarmNode",
        replace: Some("replaceFarmNode"),
        delete: Some("deleteFarmNode"),
        id_prefix: None,
    },
    Kind {
        name: "twin_pools",
        singular: "twin pool",
        schema: "TwinPoolSpec",
        key: "name",
        list: "listTwinPools",
        create: "createTwinPool",
        replace: Some("replaceTwinPool"),
        delete: Some("deleteTwinPool"),
        id_prefix: None,
    },
    Kind {
        name: "profiles",
        singular: "profile version",
        schema: "ProfileVersion",
        key: "profile",
        list: "listProfileVersions",
        create: "registerProfileVersion",
        replace: Some("replaceProfileVersion"),
        delete: Some("deleteProfileVersion"),
        id_prefix: None,
    },
    Kind {
        name: "worlds",
        singular: "world",
        schema: "WorldDefinition",
        key: "id",
        list: "listWorlds",
        create: "createWorld",
        replace: Some("replaceWorld"),
        delete: None,
        id_prefix: Some("wrl"),
    },
    Kind {
        name: "personas",
        singular: "persona",
        schema: "Persona",
        key: "id",
        list: "listPersonas",
        create: "createPersona",
        replace: Some("replacePersona"),
        delete: Some("deletePersona"),
        id_prefix: Some("prs"),
    },
    Kind {
        name: "decoys",
        singular: "decoy",
        schema: "Decoy",
        key: "id",
        list: "listDecoys",
        create: "createDecoy",
        replace: Some("replaceDecoy"),
        delete: Some("deleteDecoy"),
        id_prefix: Some("dcy"),
    },
    Kind {
        name: "campaigns",
        singular: "campaign",
        schema: "ApplyTemplate",
        key: "template",
        list: "listCampaignTemplates",
        create: "applyCampaignTemplate",
        replace: None,
        delete: None,
        id_prefix: None,
    },
    Kind {
        name: "honeytokens",
        singular: "honeytoken",
        schema: "NewHoneytoken",
        key: "name",
        list: "listHoneytokens",
        create: "createHoneytoken",
        replace: Some("updateHoneytoken"),
        delete: None,
        id_prefix: None,
    },
];

/// The key of a campaign: its template and personas (`template[prs_…,prs_…]`).
pub fn campaign_key(spec: &Map<String, Value>) -> Option<String> {
    let template = spec.get("template").and_then(Value::as_str)?;
    let personas: Vec<&str> = spec
        .get("personas")
        .and_then(Value::as_array)?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    Some(format!("{template}[{}]", personas.join(",")))
}

/// Lifecycle states a definition may ask for.
pub const TARGET_STATES: [&str; 4] = ["draft", "active", "paused", "retired"];

/// A declared object.
#[derive(Clone, Debug)]
pub struct Object {
    /// Its key.
    pub key: String,
    /// Its declared members.
    pub spec: Map<String, Value>,
}

/// A parsed, validated definition: the kinds it declares, in [`KINDS`] order.
#[derive(Debug)]
pub struct Definition {
    /// Declared kinds and their objects.
    pub kinds: Vec<(&'static Kind, Vec<Object>)>,
}

impl Definition {
    /// The objects of `kind`, if the definition declares that kind.
    pub fn objects(&self, kind: &Kind) -> Option<&[Object]> {
        self.kinds
            .iter()
            .find(|(k, _)| k.name == kind.name)
            .map(|(_, o)| o.as_slice())
    }
}

/// Reads and validates a definition file (YAML, or JSON for `.json`).
pub fn load(path: &Path, contract: &Contract) -> Result<Definition, CliError> {
    use std::io::Read;
    let shown = sanitize(&path.display().to_string());
    let f = std::fs::File::open(path)
        .map_err(|e| CliError::usage(format!("cannot read {shown}: {}", e.kind())))?;
    let mut buf = Vec::new();
    f.take(MAX_FILE + 1)
        .read_to_end(&mut buf)
        .map_err(|e| CliError::usage(format!("cannot read {shown}: {}", e.kind())))?;
    if buf.len() as u64 > MAX_FILE {
        return Err(CliError::usage(format!(
            "{shown} is larger than {MAX_FILE} bytes"
        )));
    }
    let json = path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("json"));
    let doc: Value = if json {
        serde_json::from_slice(&buf)
            .map_err(|e| CliError::usage(format!("{shown} is not valid JSON: {e}")))?
    } else {
        serde_yaml_ng::from_slice(&buf).map_err(|e| {
            CliError::usage(format!(
                "{shown} is not valid YAML: {}",
                sanitize_clip(&e.to_string(), 300)
            ))
        })?
    };
    parse(&doc, contract)
}

/// Validates a definition document.
pub fn parse(doc: &Value, contract: &Contract) -> Result<Definition, CliError> {
    let obj = doc.as_object().ok_or_else(|| {
        CliError::usage("a fleet definition is a mapping (`version: 1`, `sensors: […]`…)")
    })?;
    let mut problems: Vec<String> = Vec::new();
    match obj.get("version").and_then(Value::as_u64) {
        Some(VERSION) => {}
        Some(other) => problems.push(format!(
            "version {other} is not supported (this rsh reads version {VERSION})"
        )),
        None => problems.push(format!("missing `version: {VERSION}`")),
    }
    for k in obj.keys() {
        if k != "version" && !KINDS.iter().any(|kind| kind.name == k) {
            problems.push(format!(
                "unknown member `{}` (expected version, {})",
                sanitize_clip(k, 60),
                KINDS.iter().map(|k| k.name).collect::<Vec<_>>().join(", ")
            ));
        }
    }
    let v = contract.validator();
    let mut kinds = Vec::new();
    for kind in &KINDS {
        let Some(list) = obj.get(kind.name) else {
            continue;
        };
        let items: &[Value] = match list {
            Value::Null => &[],
            Value::Array(a) => a,
            _ => {
                problems.push(format!("`{}` must be a list", kind.name));
                continue;
            }
        };
        if items.len() > MAX_OBJECTS {
            problems.push(format!(
                "`{}` lists more than {MAX_OBJECTS} objects",
                kind.name
            ));
            continue;
        }
        let Some(schema) = contract.schema(kind.schema) else {
            problems.push(format!("the contract has no `{}` schema", kind.schema));
            continue;
        };
        let mut keys = BTreeSet::new();
        let mut objects = Vec::new();
        for (i, item) in items.iter().enumerate() {
            let Some(spec) = item.as_object() else {
                problems.push(format!("{}[{i}] must be a mapping", kind.name));
                continue;
            };
            let mut spec = spec.clone();
            if kind.is_honeytoken() {
                normalise_token(&mut spec);
            }
            if kind.is_decoy() {
                normalise_decoy(&mut spec);
            }
            let spec = &spec;
            let declared_key = spec
                .get(kind.key)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let key = if kind.is_campaign() {
                declared_key.and(campaign_key(spec))
            } else {
                declared_key.map(str::to_owned)
            };
            let Some(key) = key else {
                problems.push(format!("{}[{i}] needs `{}` (its key)", kind.name, kind.key));
                continue;
            };
            let key = key.as_str();
            let at = format!("{}[{i}] ({})", kind.name, sanitize_clip(key, 60));
            if !keys.insert(key.to_owned()) {
                problems.push(format!("{at}: `{}` is declared twice", kind.key));
            }
            let mut check = spec.clone();
            if kind.is_campaign() {
                check.remove("template");
                // The reason may come from `rsh fleet apply --reason` instead.
                check
                    .entry("reason")
                    .or_insert_with(|| json!("declared by a fleet definition"));
                if spec
                    .get("personas")
                    .and_then(Value::as_array)
                    .is_none_or(Vec::is_empty)
                {
                    problems.push(format!("{at}: `personas` must list one persona per decoy"));
                }
            }
            if kind.is_honeytoken() {
                match check.remove("state") {
                    None => {}
                    Some(Value::String(s)) if TOKEN_STATES.contains(&s.as_str()) => {}
                    Some(_) => problems.push(format!(
                        "{at}: `state` must be one of {}",
                        TOKEN_STATES.join(", ")
                    )),
                }
            }
            if kind.is_persona() && super::accounts::has_redacted(spec) {
                problems.push(format!(
                    "{at}: an account `password` is `{}`, which is what the API shows to a key \
                     without `deception.manage`: declare the password or leave the member out",
                    super::accounts::REDACTED
                ));
            }
            if kind.is_profile()
                && let Some(c) = spec.get("channel").and_then(Value::as_str)
                && !CHANNELS.contains(&c)
                && c != WITHDRAWN
            {
                problems.push(format!("{at}: unknown `channel`"));
            }
            if kind.is_decoy() {
                if spec.contains_key("approvals") {
                    problems.push(format!(
                        "{at}: `approvals` are recorded by the approval flow, not declared"
                    ));
                    check.remove("approvals");
                }
                match spec.get("lifecycle") {
                    None => {
                        check.insert("lifecycle".into(), json!("draft"));
                    }
                    Some(Value::String(s)) if TARGET_STATES.contains(&s.as_str()) => {}
                    Some(_) => problems.push(format!(
                        "{at}: `lifecycle` must be one of {}",
                        TARGET_STATES.join(", ")
                    )),
                }
            }
            // The contract's pattern does not say so, but the API takes UUIDv7 only, and
            // refuses at `apply` after the earlier kinds are already created.
            if kind.id_prefix.is_some() && kind.key == "id" && is_uuid_v7(key) == Some(false) {
                problems.push(format!(
                    "{at}: `id` is not a UUIDv7, the only form the API accepts (take one from \
                     `rsh fleet new-id`)"
                ));
            }
            for e in v.validate(schema, &Value::Object(check)) {
                problems.push(format!("{at}: {}", sanitize(&e)));
            }
            objects.push(Object {
                key: key.to_owned(),
                spec: spec.clone(),
            });
        }
        kinds.push((kind, objects));
    }
    if problems.is_empty() {
        Ok(Definition { kinds })
    } else {
        problems.truncate(100);
        Err(CliError::Usage(format!(
            "the fleet definition is invalid:\n  {}",
            problems.join("\n  ")
        )))
    }
}

/// Writes a decoy the way the API stores it: a surface without `transport` is served over
/// `tcp` (the contract's description of the member), and the API says so when read back.
fn normalise_decoy(spec: &mut Map<String, Value>) {
    let Some(profiles) = spec.get_mut("profiles").and_then(Value::as_array_mut) else {
        return;
    };
    for profile in profiles {
        let Some(surfaces) = profile.get_mut("surfaces").and_then(Value::as_array_mut) else {
            continue;
        };
        for surface in surfaces {
            if let Some(s) = surface.as_object_mut()
                && s.get("transport").is_none_or(Value::is_null)
            {
                s.insert("transport".into(), json!("tcp"));
            }
        }
    }
}

/// Writes a honeytoken the way the API stores it (names, texts, tags and placement locations
/// trimmed; tags without repetition), so that what the API serves compares equal and the name
/// that keys the token is the one it will have.
fn normalise_token(spec: &mut Map<String, Value>) {
    fn trim(v: &mut Value) {
        if let Value::String(s) = v {
            let t = s.trim();
            if t.len() != s.len() {
                *s = t.to_owned();
            }
        }
    }
    for k in ["name", "description", "campaign", "descriptor"] {
        if let Some(v) = spec.get_mut(k) {
            trim(v);
        }
    }
    if let Some(Value::Array(tags)) = spec.get_mut("tags") {
        let mut seen: Vec<Value> = Vec::with_capacity(tags.len());
        for t in tags.drain(..) {
            let mut t = t;
            trim(&mut t);
            if !seen.contains(&t) {
                seen.push(t);
            }
        }
        *tags = seen;
    }
    if let Some(Value::Array(list)) = spec.get_mut("placements") {
        for p in list {
            if let Some(location) = p.get_mut("location") {
                trim(location);
            }
        }
    }
}

fn collect_refs(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                if k == "$ref"
                    && let Some(name) = x
                        .as_str()
                        .and_then(|r| r.strip_prefix("#/components/schemas/"))
                {
                    out.insert(name.to_owned());
                }
                collect_refs(x, out);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| collect_refs(x, out)),
        _ => {}
    }
}

fn rewrite_refs(v: &mut Value) {
    match v {
        Value::Object(m) => {
            for (k, x) in m.iter_mut() {
                if k == "$ref"
                    && let Value::String(r) = x
                    && let Some(name) = r.strip_prefix("#/components/schemas/")
                {
                    *r = format!("#/$defs/{name}");
                } else {
                    rewrite_refs(x);
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(rewrite_refs),
        _ => {}
    }
}

/// The JSON Schema (2020-12) of fleet definitions, built from the contract.
pub fn json_schema(contract: &Contract) -> Value {
    let mut fleet_decoy = contract
        .schema("Decoy")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if let Some(o) = fleet_decoy.as_object_mut() {
        if let Some(Value::Object(p)) = o.get_mut("properties") {
            p.remove("approvals");
            p.insert(
                "lifecycle".into(),
                json!({"enum": TARGET_STATES, "description": "Target lifecycle state (reached through `setDecoyLifecycle`). Absent: not managed; a new decoy stays `draft`."}),
            );
        }
        if let Some(Value::Array(r)) = o.get_mut("required") {
            r.retain(|x| x != "lifecycle" && x != "approvals");
        }
        o.insert(
            "description".into(),
            json!("A decoy as the API defines it, without `approvals` (recorded by the approval flow). Internet exposure, egress and twin policy changes are filed as two-person approval requests."),
        );
    }
    let mut persona =
        json!({"allOf": [{"$ref": "#/components/schemas/Persona"}, {"required": ["id"]}]});
    let mut world =
        json!({"allOf": [{"$ref": "#/components/schemas/WorldDefinition"}, {"required": ["id"]}]});
    let mut campaign = contract
        .schema("ApplyTemplate")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if let Some(o) = campaign.as_object_mut() {
        if let Some(Value::Object(p)) = o.get_mut("properties") {
            p.insert(
                "template".into(),
                json!({"type": "string", "description": "Campaign template to instantiate (`listCampaignTemplates`)."}),
            );
        }
        if let Some(Value::Array(r)) = o.get_mut("required") {
            r.retain(|x| x != "reason");
            r.push(json!("template"));
        }
        o.insert(
            "description".into(),
            json!("An instance of a campaign template, keyed by its template and personas. Applied once: while its personas are on decoys of one campaign it is in place; its decoys are then managed as decoys. `reason` defaults to `rsh fleet apply --reason`."),
        );
    }
    let mut token = contract
        .schema("NewHoneytoken")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if let Some(o) = token.as_object_mut() {
        if let Some(Value::Object(p)) = o.get_mut("properties") {
            p.insert(
                "state".into(),
                json!({"enum": TOKEN_STATES, "description": "Target state (`updateHoneytoken`). Absent: not managed; a new token is active."}),
            );
        }
        o.insert(
            "description".into(),
            json!("A honeytoken, keyed by `name`. `name`, `description`, `campaign`, `tags` and `state` converge; the other members (`kind`, `descriptor`, `expires_at`, `placements`) are fixed at creation, and a difference stops the plan. The minted value is never printed by `apply`."),
        );
    }
    let mut roots = json!({
        "Sensor": {"$ref": "#/components/schemas/Sensor"},
        "FarmNode": {"$ref": "#/components/schemas/FarmNode"},
        "TwinPoolSpec": {"$ref": "#/components/schemas/TwinPoolSpec"},
        "ProfileVersion": {"$ref": "#/components/schemas/ProfileVersion"},
        "FleetDecoy": fleet_decoy.clone(),
        "FleetPersona": persona.clone(),
        "FleetWorld": world.clone(),
        "FleetCampaign": campaign.clone(),
        "FleetHoneytoken": token.clone(),
    });
    let mut names = BTreeSet::new();
    collect_refs(&roots, &mut names);
    let mut done = BTreeSet::new();
    while let Some(n) = names.iter().find(|n| !done.contains(*n)).cloned() {
        done.insert(n.clone());
        if let Some(s) = contract.schema(&n) {
            collect_refs(s, &mut names);
        }
        if done.len() > 2000 {
            break;
        }
    }
    let mut defs = Map::new();
    for n in &done {
        if let Some(s) = contract.schema(n) {
            defs.insert(n.clone(), s.clone());
        }
    }
    rewrite_refs(&mut fleet_decoy);
    rewrite_refs(&mut persona);
    rewrite_refs(&mut world);
    rewrite_refs(&mut campaign);
    rewrite_refs(&mut token);
    defs.insert("FleetDecoy".into(), fleet_decoy);
    defs.insert("FleetPersona".into(), persona);
    defs.insert("FleetWorld".into(), world);
    defs.insert("FleetCampaign".into(), campaign);
    defs.insert("FleetHoneytoken".into(), token);
    let mut defs = Value::Object(defs);
    rewrite_refs(&mut defs);
    rewrite_refs(&mut roots);
    let list = |item: &str, about: &str| json!({"type": ["array", "null"], "items": {"$ref": format!("#/$defs/{item}")}, "description": about});
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "urn:rshoney:rsh:fleet-definition:1",
        "title": "RSHoney fleet definition",
        "description": format!(
            "Declarative fleet definition read by `rsh fleet plan|apply` (contract version {}). \
             Members left out of an object are not managed; kinds left out are not touched.",
            contract.version
        ),
        "type": "object",
        "additionalProperties": false,
        "required": ["version"],
        "properties": {
            "version": {"const": VERSION, "description": "Format version."},
            "sensors": list("Sensor", "Sensors, keyed by `id`."),
            "farm_nodes": list("FarmNode", "Farm nodes, keyed by `name`."),
            "twin_pools": list("TwinPoolSpec", "Twin pools, keyed by `name`."),
            "profiles": list("ProfileVersion", "Profile versions, keyed by `profile`; `channel` is reached by promotion."),
            "worlds": list("FleetWorld", "Fictional organisations, keyed by `id` (required here)."),
            "personas": list("FleetPersona", "Personas, keyed by `id` (required here)."),
            "decoys": list("FleetDecoy", "Decoys and their exposure, keyed by `id`."),
            "campaigns": list("FleetCampaign", "Campaign template instances, keyed by template and personas."),
            "honeytokens": list("FleetHoneytoken", "Honeytokens, keyed by `name`."),
        },
        "$defs": defs,
    })
}

const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// Whether the 26-character suffix of `<prefix>_<suffix>` encodes a version-7, RFC 4122 variant
/// UUID; `None` when the suffix is not such an encoding at all (the contract's pattern says so).
fn is_uuid_v7(id: &str) -> Option<bool> {
    let (_, suffix) = id.split_once('_')?;
    if suffix.len() != 26 {
        return None;
    }
    let value = suffix.bytes().try_fold(0u128, |v, b| {
        let digit = ALPHABET.iter().position(|a| *a == b)?;
        v.checked_mul(32)?.checked_add(u128::try_from(digit).ok()?)
    })?;
    Some((value >> 76) & 0xf == 7 && (value >> 62) & 0b11 == 0b10)
}

/// Lower-case Crockford base32 of a 128-bit value: 26 characters, the first in `0-7`.
pub fn crockford(v: u128) -> String {
    let mut out = String::with_capacity(26);
    for i in (0..26u32).rev() {
        let idx = ((v >> (i * 5)) & 0x1f) as usize;
        out.push(char::from(*ALPHABET.get(idx).unwrap_or(&b'0')));
    }
    out
}

/// A new identifier for `kind` (`sensor`, `world`, `persona`, `decoy`): prefix and UUIDv7.
pub fn new_id(kind: &str) -> Result<String, CliError> {
    let prefix = KINDS
        .iter()
        .find(|k| k.singular == kind || k.name == kind)
        .and_then(|k| k.id_prefix)
        .ok_or_else(|| {
            CliError::usage(format!(
                "no identifier format for `{}` (sensor, world, persona or decoy; the other kinds are keyed by name)",
                sanitize_clip(kind, 40)
            ))
        })?;
    Ok(format!(
        "{prefix}_{}",
        crockford(uuid::Uuid::now_v7().as_u128())
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_match_the_contract() {
        let Ok(c) = crate::contract::contract() else {
            return;
        };
        for (kind, schema) in [
            ("decoy", "DecoyId"),
            ("persona", "PersonaId"),
            ("sensor", "SensorId"),
        ] {
            let id = new_id(kind).unwrap_or_default();
            let s = json!({"$ref": format!("#/components/schemas/{schema}")});
            assert!(c.validator().matches(&s, &json!(id)), "{id}");
        }
        assert_eq!(crockford(0), "0".repeat(26));
        assert_eq!(crockford(u128::MAX), format!("7{}", "z".repeat(25)));
        assert!(new_id("farm node").is_err());
    }

    #[test]
    fn only_uuid_v7_identifiers_are_accepted_by_the_api() {
        let fresh = new_id("decoy").unwrap_or_default();
        assert_eq!(is_uuid_v7(&fresh), Some(true), "{fresh}");
        assert_eq!(is_uuid_v7("dcy_0aaaaaaaaaeaa8aaaaaaaaaaaa"), Some(true));
        // Version 5 (as the API once answered), a wrong variant, and no encoding at all.
        assert_eq!(is_uuid_v7("dcy_0aaaaaaaaaaaaaaaaaaaaaaaaa"), Some(false));
        assert_eq!(is_uuid_v7("dcy_0aaaaaaaaaeaacaaaaaaaaaaaa"), Some(false));
        assert_eq!(is_uuid_v7("dcy_8aaaaaaaaaeaa8aaaaaaaaaaaa"), None);
        assert_eq!(is_uuid_v7("dcy_short"), None);
        assert_eq!(is_uuid_v7("noprefix"), None);
    }

    #[test]
    fn a_surface_without_a_transport_is_tcp_as_the_api_says_when_read_back() {
        let spec = json!({"profiles": [
            {"profile": "a@1", "surfaces": [
                {"port": 443, "protocol": "https"},
                {"port": 500, "protocol": "ike", "transport": "udp"},
                {"port": 80, "protocol": "http", "transport": null},
                "not an object"
            ]},
            {"profile": "b@1"},
            7
        ]});
        let mut spec = spec.as_object().cloned().unwrap_or_default();
        normalise_decoy(&mut spec);
        let surfaces = &spec["profiles"][0]["surfaces"];
        assert_eq!(surfaces[0]["transport"], "tcp");
        assert_eq!(surfaces[1]["transport"], "udp");
        assert_eq!(surfaces[2]["transport"], "tcp");
        assert_eq!(surfaces[3], "not an object");
    }

    #[test]
    fn every_kind_names_existing_operations() {
        let Ok(c) = crate::contract::contract() else {
            return;
        };
        for k in &KINDS {
            for op in k.operations() {
                assert!(c.op(op).is_some(), "{op}");
            }
            assert!(c.schema(k.schema).is_some(), "{}", k.schema);
            if let Some(r) = k.replace {
                assert!(c.op(r).is_some_and(|o| o.requires_if_match()));
            }
        }
    }

    #[test]
    fn schema_is_self_contained() {
        let Ok(c) = crate::contract::contract() else {
            return;
        };
        let s = json_schema(c);
        let text = s.to_string();
        assert!(!text.contains("#/components/"));
        let mut refs = BTreeSet::new();
        fn walk(v: &Value, out: &mut BTreeSet<String>) {
            match v {
                Value::Object(m) => {
                    for (k, x) in m {
                        if k == "$ref"
                            && let Some(r) = x.as_str().and_then(|r| r.strip_prefix("#/$defs/"))
                        {
                            out.insert(r.to_owned());
                        }
                        walk(x, out);
                    }
                }
                Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
                _ => {}
            }
        }
        walk(&s, &mut refs);
        for r in refs {
            assert!(s.pointer(&format!("/$defs/{r}")).is_some(), "{r}");
        }
    }

    #[test]
    fn rejects_bad_definitions() {
        let Ok(c) = crate::contract::contract() else {
            return;
        };
        let bad = json!({"version": 2, "extra": 1, "decoys": [{"id": "dcy_0aaaaaaaaaaaaaaaaaaaaaaaaa", "approvals": []}]});
        let msg = parse(&bad, c)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(msg.contains("version 2"), "{msg}");
        assert!(msg.contains("unknown member `extra`"), "{msg}");
        assert!(msg.contains("approvals"), "{msg}");
        assert!(msg.contains("missing required field"), "{msg}");
        let ok = json!({"version": 1, "farm_nodes": null});
        assert!(parse(&ok, c).is_ok());
    }
}
