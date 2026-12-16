//! Loading and parsing catalogue descriptors.

use serde::de::DeserializeOwned;

use crate::services::DecoyContext;

/// Text of catalogue descriptor `kind`/`name`, with a message naming what is missing.
pub fn load_text(ctx: &DecoyContext<'_>, kind: &str, name: &str) -> Result<String, String> {
    ctx.catalog
        .descriptor(kind, name)
        .map_err(|e| format!("{kind}/{name}: {e}"))
}

/// Parses a YAML (or JSON) document, naming it (`what`) in errors.
pub fn parse_yaml<T: DeserializeOwned>(what: &str, text: &str) -> Result<T, String> {
    serde_yaml_ng::from_str(text).map_err(|e| format!("{what}: {e}"))
}

/// Parses a YAML (or JSON) document through a JSON value, so that enums are written as maps
/// (`{ kept: { octets: 8 } }`) as in the engine personas that are JSON-first (SNMP, IKE).
pub fn parse_yaml_as_json<T: DeserializeOwned>(what: &str, text: &str) -> Result<T, String> {
    let v: serde_json::Value = serde_yaml_ng::from_str(text).map_err(|e| format!("{what}: {e}"))?;
    serde_json::from_value(v).map_err(|e| format!("{what}: {e}"))
}

/// Parses descriptor `kind`/`name` from the catalogue as YAML (or JSON).
pub fn load_descriptor<T: DeserializeOwned>(
    ctx: &DecoyContext<'_>,
    kind: &str,
    name: &str,
) -> Result<T, String> {
    let text = load_text(ctx, kind, name)?;
    parse_yaml(&format!("descriptor {kind}/{name}"), &text)
}

/// The descriptor text and its SHA-256 (hex), for documents that key shared state.
pub fn text_and_digest(
    ctx: &DecoyContext<'_>,
    kind: &str,
    name: &str,
) -> Result<(String, String), String> {
    use sha2::Digest;
    let text = load_text(ctx, kind, name)?;
    let digest = hex::encode(sha2::Sha256::digest(text.as_bytes()));
    Ok((text, digest))
}
