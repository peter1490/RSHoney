//! YAML loading. Enums are written as single-key maps (`{ hex: "00" }`, `- done: {…}`), the
//! same shape JSON uses, so personas and descriptors read the same in both formats.

use serde::de::DeserializeOwned;

/// Deserialises YAML, accepting single-key maps for enum variants at any depth.
pub fn from_str<T: DeserializeOwned>(text: &str) -> Result<T, serde_yaml_ng::Error> {
    serde_yaml_ng::with::singleton_map_recursive::deserialize(
        serde_yaml_ng::Deserializer::from_str(text),
    )
}
