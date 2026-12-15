//! YAML loading shared by every descriptor: enums with data are written as single-key maps
//! (`equality: {attribute: cn}`), the same shape as their JSON form.

use serde::de::DeserializeOwned;

/// Parses `text` with single-key-map enums.
pub(crate) fn from_str<T: DeserializeOwned>(text: &str) -> Result<T, serde_yaml_ng::Error> {
    serde_yaml_ng::with::singleton_map_recursive::deserialize(
        serde_yaml_ng::Deserializer::from_str(text),
    )
}
