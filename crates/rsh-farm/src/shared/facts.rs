//! Per-decoy facts of service descriptors and their placeholders.
//!
//! A descriptor's `facts` map names where each value comes from ([`FactSource`]): the decoy's
//! runtime fact tree, a transformation of it, random bytes kept per decoy, or a literal.
//! [`resolve_facts`] turns the map into values; two placeholder syntaxes render them, each
//! kept because documents of both kinds exist:
//!
//! * `{{name}}` in raw descriptor text ([`substitute_braces`], [`load_with_facts`]: the
//!   directory documents of LDAP and Kerberos). The text is not parsed first, so the values
//!   must be safe inside a double-quoted YAML string and a DN ([`check_text_safe`]).
//! * `${fact:name}` in the string values of a YAML document ([`substitute_fact`],
//!   [`persona_with_facts`]: the engine personas of Redis and SQL Server). The document is
//!   parsed and re-serialised, so any value is safe.
//!
//! **No placeholder renders a secret.** The fact tree a decoy gets
//! ([`crate::catalog::runtime_facts`]) holds no password, and [`decoy_fact`] refuses every
//! path under `accounts` and `certificates` besides.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::events::Basis;
use crate::services::DecoyContext;

/// Most facts one descriptor names.
pub const MAX_FACTS: usize = 64;
/// Longest fact value [`check_text_safe`] lets into raw text.
pub const MAX_TEXT_FACT_LEN: usize = 512;

/// How a service descriptor labels answers in events (`rshoney.response` basis): what its
/// documents were made from. Not visible to the client.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BasisName {
    /// Captured from the reference system.
    Exact,
    /// Validated class behaviour.
    Class,
    /// Nearest answer.
    Degraded,
    /// Written without a reference (the default: nothing claims otherwise).
    #[default]
    Synthetic,
}

impl BasisName {
    /// The farm's basis.
    pub fn basis(self) -> Basis {
        match self {
            BasisName::Exact => Basis::Exact,
            BasisName::Class => Basis::Class,
            BasisName::Degraded => Basis::Degraded,
            BasisName::Synthetic => Basis::Synthetic,
        }
    }
}

/// Where the value of a fact comes from, per decoy. Written as a map with exactly one key:
/// `{ decoy_fact: host.fqdn }`, `{ derived: { from, transform } }`, `{ kept: { octets: 16 } }`
/// or `{ value: text }`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "FactSourceRepr", into = "FactSourceRepr")]
pub enum FactSource {
    /// A value of the decoy's runtime fact tree, by dotted path (`host.fqdn`, `os.version`).
    DecoyFact(String),
    /// A value of the decoy's runtime fact tree, transformed.
    Derived {
        /// Dotted path in the fact tree.
        from: String,
        /// Transformation.
        transform: Transform,
    },
    /// `octets` random bytes in lower-case hex, generated once per decoy and kept across
    /// restarts (object GUIDs, domain identifiers, serial numbers, engine identifiers).
    Kept {
        /// Number of random bytes (1 to 64).
        octets: u8,
    },
    /// A literal value.
    Value(String),
}

/// The written form of a [`FactSource`]: one key of four.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FactSourceRepr {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    decoy_fact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    derived: Option<DerivedRepr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kept: Option<KeptRepr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    value: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DerivedRepr {
    from: String,
    transform: Transform,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeptRepr {
    octets: u8,
}

impl TryFrom<FactSourceRepr> for FactSource {
    type Error = String;

    fn try_from(r: FactSourceRepr) -> Result<Self, String> {
        match (r.decoy_fact, r.derived, r.kept, r.value) {
            (Some(path), None, None, None) => Ok(Self::DecoyFact(path)),
            (None, Some(d), None, None) => Ok(Self::Derived {
                from: d.from,
                transform: d.transform,
            }),
            (None, None, Some(k), None) => Ok(Self::Kept { octets: k.octets }),
            (None, None, None, Some(v)) => Ok(Self::Value(v)),
            _ => Err("a fact source names exactly one of decoy_fact, derived, kept, value".into()),
        }
    }
}

impl From<FactSource> for FactSourceRepr {
    fn from(f: FactSource) -> Self {
        match f {
            FactSource::DecoyFact(path) => Self {
                decoy_fact: Some(path),
                ..Self::default()
            },
            FactSource::Derived { from, transform } => Self {
                derived: Some(DerivedRepr { from, transform }),
                ..Self::default()
            },
            FactSource::Kept { octets } => Self {
                kept: Some(KeptRepr { octets }),
                ..Self::default()
            },
            FactSource::Value(v) => Self {
                value: Some(v),
                ..Self::default()
            },
        }
    }
}

/// A transformation of a decoy fact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transform {
    /// Upper case (`corp.example` → `CORP.EXAMPLE`, a realm).
    Upper,
    /// Lower case.
    Lower,
    /// A DNS name as a naming context: `corp.example` → `DC=corp,DC=example`.
    DnUpper,
    /// A DNS name as a naming context in lower case: `dc=corp,dc=example`.
    DnLower,
    /// The first label of a DNS name (`dc01.corp.example` → `dc01`).
    FirstLabel,
}

impl Transform {
    /// `v` transformed.
    pub fn apply(self, v: &str) -> String {
        match self {
            Transform::Upper => v.to_uppercase(),
            Transform::Lower => v.to_lowercase(),
            Transform::DnUpper | Transform::DnLower => {
                let key = if self == Transform::DnUpper {
                    "DC"
                } else {
                    "dc"
                };
                v.trim_end_matches('.')
                    .split('.')
                    .filter(|l| !l.is_empty())
                    .map(|l| format!("{key}={l}"))
                    .collect::<Vec<_>>()
                    .join(",")
            }
            Transform::FirstLabel => v.split('.').next().unwrap_or_default().to_owned(),
        }
    }
}

/// Whether a fact path may be shown to a client: nothing under the persona's accounts
/// (passwords) or certificates (key references) ever is.
pub fn fact_path_allowed(path: &str) -> bool {
    let first = path.split('.').find(|p| !p.is_empty()).unwrap_or("");
    !(first.eq_ignore_ascii_case("accounts") || first.eq_ignore_ascii_case("certificates"))
}

/// The value at a dotted path of the decoy's fact tree, as text. `None` for a path that is
/// missing, not a scalar, or not allowed ([`fact_path_allowed`]).
pub fn decoy_fact(facts: &Value, path: &str) -> Option<String> {
    if !fact_path_allowed(path) {
        return None;
    }
    let mut v = facts;
    for part in path.split('.').filter(|p| !p.is_empty()) {
        v = match v {
            Value::Object(m) => m.get(part)?,
            Value::Array(a) => a.get(part.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Whether `name` is a plain fact name: letters, digits, `-` and `_`, at most 64.
pub fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// What to do with a decoy fact the tree does not have.
#[derive(Debug)]
pub enum MissingFact<'a> {
    /// The descriptor is refused: a document that names a host it does not know would
    /// contradict the decoy (directory, key-value and database personas).
    Error,
    /// The fact is left out with a warning, so the engine persona keeps its own value
    /// (SNMP, whose personas carry a value for every object).
    Warn(&'a mut Vec<String>),
}

/// The per-decoy values of a descriptor's `facts`. Kept facts are generated once per decoy
/// and `kept_kind`, and stored by the catalogue across restarts.
pub fn resolve_facts(
    ctx: &DecoyContext<'_>,
    kept_kind: &str,
    facts: &BTreeMap<String, FactSource>,
    mut missing: MissingFact<'_>,
) -> Result<BTreeMap<String, String>, String> {
    if facts.len() > MAX_FACTS {
        return Err(format!("at most {MAX_FACTS} facts"));
    }
    let mut out = BTreeMap::new();
    for (name, source) in facts {
        if !plain_name(name) {
            return Err(format!(
                "fact {name:?}: a fact needs a plain name (letters, digits, '-', '_', at most 64)"
            ));
        }
        let path = match source {
            FactSource::DecoyFact(path) | FactSource::Derived { from: path, .. } => Some(path),
            _ => None,
        };
        if let Some(path) = path
            && !fact_path_allowed(path)
        {
            return Err(format!(
                "fact {name}: {path:?} is under accounts or certificates, which are never shown"
            ));
        }
        let looked_up = match source {
            FactSource::Value(v) => Some(v.clone()),
            FactSource::DecoyFact(path) => decoy_fact(ctx.facts, path),
            FactSource::Derived { from, transform } => {
                decoy_fact(ctx.facts, from).map(|v| transform.apply(&v))
            }
            FactSource::Kept { octets } => {
                if *octets == 0 || *octets > 64 {
                    return Err(format!("fact {name}: kept octets must be 1 to 64"));
                }
                let env = ctx.shared.env.clone();
                let n = usize::from(*octets);
                let bytes = ctx
                    .catalog
                    .persistent(kept_kind, &format!("{}-{name}", ctx.decoy.id), &mut || {
                        let mut b = vec![0u8; n];
                        env.fill_random(&mut b);
                        b
                    })
                    .map_err(|e| format!("fact {name}: {e}"))?;
                Some(hex::encode(bytes))
            }
        };
        match looked_up {
            Some(value) => {
                out.insert(name.clone(), value);
            }
            None => {
                let path = path.map(String::as_str).unwrap_or_default();
                match &mut missing {
                    MissingFact::Error => {
                        return Err(format!("fact {name}: the decoy has no fact {path:?}"));
                    }
                    MissingFact::Warn(w) => w.push(format!(
                        "fact {name}: decoy fact {path:?} not found; the persona's value is kept"
                    )),
                }
            }
        }
    }
    Ok(out)
}

/// [`resolve_facts`] for documents rendered as raw text with `{{name}}` placeholders: a
/// missing decoy fact is an error and every value must pass [`check_text_safe`].
pub fn resolve_text_facts(
    ctx: &DecoyContext<'_>,
    kept_kind: &str,
    facts: &BTreeMap<String, FactSource>,
) -> Result<BTreeMap<String, String>, String> {
    let values = resolve_facts(ctx, kept_kind, facts, MissingFact::Error)?;
    check_text_safe(&values)?;
    Ok(values)
}

/// Refuses values that are unsafe in raw text: longer than [`MAX_TEXT_FACT_LEN`] characters,
/// or holding a control character, a quote, a backslash or a brace (YAML strings and DNs).
pub fn check_text_safe(facts: &BTreeMap<String, String>) -> Result<(), String> {
    for (name, v) in facts {
        let unsafe_char = v
            .chars()
            .any(|c| c.is_control() || matches!(c, '"' | '\\' | '{' | '}'));
        if v.chars().count() > MAX_TEXT_FACT_LEN || unsafe_char {
            return Err(format!(
                "fact {name}: the value is longer than {MAX_TEXT_FACT_LEN} characters or contains a control character, a quote, a backslash or a brace"
            ));
        }
    }
    Ok(())
}

/// Replaces every `{{name}}` in `text` with its fact. A placeholder without a fact is an
/// error naming the document (`what`).
pub fn substitute_braces(
    what: &str,
    text: &str,
    facts: &BTreeMap<String, String>,
) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        let (head, tail) = rest.split_at(start);
        out.push_str(head);
        let body = tail.get(2..).unwrap_or_default();
        let Some(end) = body.find("}}") else {
            return Err(format!("{what}: unterminated placeholder"));
        };
        let name = body.get(..end).unwrap_or_default().trim();
        match facts.get(name) {
            Some(v) => out.push_str(v),
            None => {
                return Err(format!(
                    "{what}: placeholder {{{{{name}}}}} has no fact in the service descriptor"
                ));
            }
        }
        rest = body.get(end.saturating_add(2)..).unwrap_or_default();
    }
    out.push_str(rest);
    Ok(out)
}

/// Loads descriptor `kind`/`name` with its `{{name}}` placeholders replaced by `facts`.
pub fn load_with_facts(
    ctx: &DecoyContext<'_>,
    kind: &str,
    name: &str,
    facts: &BTreeMap<String, String>,
) -> Result<String, String> {
    let text = super::descriptor::load_text(ctx, kind, name)?;
    substitute_braces(&format!("{kind}/{name}"), &text, facts)
}

const FACT_OPEN: &str = "${fact:";

/// Replaces every `${fact:<name>}` in `s`. An unknown name is an error.
pub fn substitute_fact(s: &str, facts: &BTreeMap<String, String>) -> Result<String, String> {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find(FACT_OPEN) {
        out.push_str(rest.get(..i).unwrap_or(""));
        let after = rest.get(i.saturating_add(FACT_OPEN.len())..).unwrap_or("");
        let Some(end) = after.find('}') else {
            return Err(format!("unterminated fact placeholder in {s:?}"));
        };
        let name = after.get(..end).unwrap_or("");
        let value = facts.get(name).ok_or_else(|| {
            format!("fact placeholder ${{fact:{name}}}: the descriptor names no fact {name:?}")
        })?;
        out.push_str(value);
        rest = after.get(end.saturating_add(1)..).unwrap_or("");
    }
    out.push_str(rest);
    Ok(out)
}

fn substitute_value(
    v: &mut serde_yaml_ng::Value,
    facts: &BTreeMap<String, String>,
) -> Result<(), String> {
    use serde_yaml_ng::Value as Y;
    match v {
        Y::String(s) if s.contains(FACT_OPEN) => {
            *s = substitute_fact(s, facts)?;
        }
        Y::Sequence(items) => {
            for i in items {
                substitute_value(i, facts)?;
            }
        }
        Y::Mapping(m) => {
            for (_, i) in m.iter_mut() {
                substitute_value(i, facts)?;
            }
        }
        Y::Tagged(t) => substitute_value(&mut t.value, facts)?,
        _ => {}
    }
    Ok(())
}

/// An engine persona text with its `${fact:<name>}` placeholders (in any string value)
/// replaced. Text without placeholders is returned unchanged.
pub fn persona_with_facts(
    what: &str,
    text: &str,
    facts: &BTreeMap<String, String>,
) -> Result<String, String> {
    if !text.contains(FACT_OPEN) {
        return Ok(text.to_owned());
    }
    let mut v: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(text).map_err(|e| format!("{what}: {e}"))?;
    substitute_value(&mut v, facts).map_err(|e| format!("{what}: {e}"))?;
    serde_yaml_ng::to_string(&v).map_err(|e| format!("{what}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> BTreeMap<String, String> {
        [("os".to_owned(), "Linux 6.1".to_owned())]
            .into_iter()
            .collect()
    }

    #[test]
    fn both_placeholder_syntaxes_render_and_refuse_unknown_names() {
        assert_eq!(
            substitute_fact("os:${fact:os} x", &facts()).as_deref(),
            Ok("os:Linux 6.1 x")
        );
        assert_eq!(
            substitute_fact("plain {version}", &facts()).as_deref(),
            Ok("plain {version}")
        );
        assert!(substitute_fact("${fact:nope}", &facts()).is_err());
        assert!(substitute_fact("${fact:os", &facts()).is_err());
        assert_eq!(
            substitute_braces("d", "os: \"{{ os }}\"", &facts()).as_deref(),
            Ok("os: \"Linux 6.1\"")
        );
        assert!(substitute_braces("d", "{{nope}}", &facts()).is_err());
        assert!(substitute_braces("d", "{{os", &facts()).is_err());
    }

    #[test]
    fn persona_text_round_trips_with_facts() {
        let text = "a:\n  - \"os:${fact:os}\"\n  - { simple: \"PONG\" }\nb: \"0010\"\n";
        let out = persona_with_facts("p", text, &facts()).unwrap_or_else(|e| panic!("{e}"));
        let v: Value = serde_yaml_ng::from_str(&out).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(v["a"][0], "os:Linux 6.1");
        assert_eq!(v["a"][1]["simple"], "PONG");
        assert_eq!(v["b"], "0010");
        assert_eq!(
            persona_with_facts("p", "x: 1\n", &facts()).as_deref(),
            Ok("x: 1\n")
        );
    }

    #[test]
    fn fact_sources_parse_as_one_key_maps() {
        let m: BTreeMap<String, FactSource> = serde_yaml_ng::from_str(
            "a: { value: x }\nb: { decoy_fact: os.name }\nc: { kept: { octets: 8 } }\nd: { derived: { from: host.fqdn, transform: dn_upper } }\n",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(m.get("c"), Some(&FactSource::Kept { octets: 8 }));
        assert_eq!(
            m.get("d"),
            Some(&FactSource::Derived {
                from: "host.fqdn".into(),
                transform: Transform::DnUpper
            })
        );
        // The same through a JSON value (the SNMP descriptor's path).
        let v: Value = serde_yaml_ng::from_str("x: { kept: { octets: 2 } }\n")
            .unwrap_or_else(|e| panic!("{e}"));
        let j: BTreeMap<String, FactSource> =
            serde_json::from_value(v).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(j.get("x"), Some(&FactSource::Kept { octets: 2 }));
        assert!(
            serde_yaml_ng::from_str::<FactSource>("{ value: x, kept: { octets: 1 } }").is_err()
        );
        assert_eq!(Transform::FirstLabel.apply("dc01.corp.example"), "dc01");
        assert_eq!(
            Transform::DnLower.apply("corp.example."),
            "dc=corp,dc=example"
        );
    }

    #[test]
    fn unsafe_text_values_are_refused() {
        let ok: BTreeMap<String, String> = [("a".to_owned(), "plain".to_owned())].into();
        assert!(check_text_safe(&ok).is_ok());
        for bad in [
            "a\"b",
            "a\\b",
            "{x}",
            "a\nb",
            &"x".repeat(MAX_TEXT_FACT_LEN + 1),
        ] {
            let m: BTreeMap<String, String> = [("a".to_owned(), bad.to_owned())].into();
            assert!(check_text_safe(&m).is_err(), "{bad:?}");
        }
    }

    /// No placeholder can render a password: the runtime fact tree has none, and the paths
    /// that held them are refused whatever the tree holds.
    #[test]
    fn no_placeholder_renders_a_password() {
        let persona: rsh_core::persona::Persona = serde_yaml_ng::from_str(include_str!(
            "../../tests/fixtures/illustrative-persona-gw-edge-01.yaml"
        ))
        .unwrap_or_else(|e| panic!("{e}"));
        let passwords: Vec<String> = persona
            .accounts
            .iter()
            .filter_map(|a| a.password.clone())
            .collect();
        assert!(
            !passwords.is_empty(),
            "the fixture has passwords to look for"
        );
        let tree = crate::catalog::runtime_facts(&persona);
        // Every scalar path of the tree, rendered through both syntaxes.
        let mut paths = Vec::new();
        collect_paths(&tree, String::new(), &mut paths);
        assert!(paths.iter().any(|p| p.starts_with("host.")));
        for path in &paths {
            let Some(v) = decoy_fact(&tree, path) else {
                continue;
            };
            let facts: BTreeMap<String, String> = [("f".to_owned(), v)].into();
            let a = substitute_braces("d", "{{f}}", &facts).unwrap_or_default();
            let b = substitute_fact("${fact:f}", &facts).unwrap_or_default();
            for pw in &passwords {
                assert!(
                    !a.contains(pw.as_str()) && !b.contains(pw.as_str()),
                    "{path}"
                );
            }
        }
        // Even a tree that still held passwords renders none of them.
        let raw = persona.facts();
        for i in 0..persona.accounts.len() {
            assert_eq!(decoy_fact(&raw, &format!("accounts.{i}.password")), None);
            assert_eq!(decoy_fact(&raw, &format!(".Accounts.{i}.password")), None);
        }
        assert_eq!(decoy_fact(&raw, "certificates.0.reference"), None);
    }

    fn collect_paths(v: &Value, prefix: String, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                for (k, v) in m {
                    let p = if prefix.is_empty() {
                        k.clone()
                    } else {
                        format!("{prefix}.{k}")
                    };
                    collect_paths(v, p, out);
                }
            }
            Value::Array(a) => {
                for (i, v) in a.iter().enumerate() {
                    collect_paths(v, format!("{prefix}.{i}"), out);
                }
            }
            _ => out.push(prefix),
        }
    }

    proptest::proptest! {
        #[test]
        fn substitution_never_panics(s in ".{0,256}") {
            let _ = substitute_fact(&s, &facts());
            let _ = substitute_braces("d", &s, &facts());
            let _ = persona_with_facts("p", &s, &facts());
        }
    }
}
