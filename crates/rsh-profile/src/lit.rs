//! Byte literals and template sources as they appear in YAML.
//!
//! Wire data is bytes, YAML is text. A [`ByteLit`] is written either as a plain YAML string
//! (its UTF-8 bytes) or as `{ hex: "…" }` / `{ base64: "…" }` for bytes that are not valid
//! UTF-8 or that would be ambiguous in YAML. A [`TemplateSource`] adds interpolation and
//! concatenation on top of that.

use std::fmt;

use base64::Engine as _;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Raw bytes written in YAML as a string, `{ hex: "…" }` or `{ base64: "…" }`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ByteLit(pub Vec<u8>);

impl ByteLit {
    /// The bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl From<&str> for ByteLit {
    fn from(s: &str) -> Self {
        ByteLit(s.as_bytes().to_vec())
    }
}

impl From<Vec<u8>> for ByteLit {
    fn from(v: Vec<u8>) -> Self {
        ByteLit(v)
    }
}

/// Serialises bytes as a string when they are printable UTF-8 (tab, CR and LF allowed),
/// as `{ hex: "…" }` otherwise.
fn serialize_byte_str<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    match std::str::from_utf8(bytes) {
        Ok(s)
            if !s
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n')) =>
        {
            serializer.serialize_str(s)
        }
        _ => {
            let mut map = serializer.serialize_map(Some(1))?;
            map.serialize_entry("hex", &hex::encode(bytes))?;
            map.end()
        }
    }
}

impl Serialize for ByteLit {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_byte_str(&self.0, serializer)
    }
}

struct ByteRef<'a>(&'a [u8]);

impl Serialize for ByteRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_byte_str(self.0, serializer)
    }
}

/// `#[serde(with = "...")]` helpers that write [`bytes::Bytes`] in the [`ByteLit`] form, so
/// plans and request views read well in JSON telemetry and round-trip losslessly.
pub(crate) mod bytes_serde {
    use bytes::Bytes;
    use serde::{Deserialize, Deserializer, Serializer};

    use super::{ByteLit, ByteRef, serialize_byte_str};

    pub(crate) fn serialize<S: Serializer>(b: &Bytes, s: S) -> Result<S::Ok, S::Error> {
        serialize_byte_str(b, s)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Bytes, D::Error> {
        ByteLit::deserialize(d).map(|b| Bytes::from(b.0))
    }

    /// For `Option<Bytes>`.
    pub(crate) mod opt {
        use super::*;

        pub(crate) fn serialize<S: Serializer>(b: &Option<Bytes>, s: S) -> Result<S::Ok, S::Error> {
            match b {
                Some(b) => s.serialize_some(&ByteRef(b)),
                None => s.serialize_none(),
            }
        }

        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            d: D,
        ) -> Result<Option<Bytes>, D::Error> {
            Option::<ByteLit>::deserialize(d).map(|o| o.map(|b| Bytes::from(b.0)))
        }
    }

    /// For `Vec<(Bytes, Bytes)>` (header lines): a sequence of `[name, value]` pairs.
    pub(crate) mod pairs {
        use super::*;

        pub(crate) fn serialize<S: Serializer>(
            v: &[(Bytes, Bytes)],
            s: S,
        ) -> Result<S::Ok, S::Error> {
            s.collect_seq(v.iter().map(|(a, b)| (ByteRef(a), ByteRef(b))))
        }

        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            d: D,
        ) -> Result<Vec<(Bytes, Bytes)>, D::Error> {
            Vec::<(ByteLit, ByteLit)>::deserialize(d).map(|v| {
                v.into_iter()
                    .map(|(a, b)| (Bytes::from(a.0), Bytes::from(b.0)))
                    .collect()
            })
        }
    }
}

/// `#[serde(with = "...")]` helper writing a `Vec<u8>` in the [`ByteLit`] form.
pub(crate) mod bytes_vec {
    use serde::{Deserialize, Deserializer, Serializer};

    use super::{ByteLit, serialize_byte_str};

    pub(crate) fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        serialize_byte_str(b, s)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        ByteLit::deserialize(d).map(|b| b.0)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EncodedForm {
    #[serde(default)]
    hex: Option<String>,
    #[serde(default)]
    base64: Option<String>,
}

fn decode_encoded<E: de::Error>(form: EncodedForm) -> Result<Vec<u8>, E> {
    match (form.hex, form.base64) {
        (Some(h), None) => {
            let cleaned: String = h.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            hex::decode(cleaned).map_err(|e| E::custom(format!("invalid hex: {e}")))
        }
        (None, Some(b)) => {
            let cleaned: String = b.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            base64::engine::general_purpose::STANDARD
                .decode(cleaned)
                .map_err(|e| E::custom(format!("invalid base64: {e}")))
        }
        _ => Err(E::custom("expected exactly one of `hex` or `base64`")),
    }
}

struct ByteLitVisitor;

impl<'de> Visitor<'de> for ByteLitVisitor {
    type Value = ByteLit;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a string, or a map with `hex` or `base64`")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<ByteLit, E> {
        Ok(ByteLit(v.as_bytes().to_vec()))
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<ByteLit, A::Error> {
        let form = EncodedForm::deserialize(de::value::MapAccessDeserializer::new(map))?;
        decode_encoded(form).map(ByteLit)
    }
}

impl<'de> Deserialize<'de> for ByteLit {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(ByteLitVisitor)
    }
}

/// Source text of a template.
///
/// * a YAML string is interpolated (`${…}` expressions, `$$` for a literal `$`);
/// * `{ hex: … }` and `{ base64: … }` are literal bytes, never interpolated;
/// * `{ parts: [ … ] }` concatenates any of the above.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TemplateSource {
    /// Interpolated text.
    Text(String),
    /// Literal bytes.
    Bytes(Vec<u8>),
    /// Concatenation.
    Parts(Vec<TemplateSource>),
}

impl TemplateSource {
    /// Interpolated text.
    pub fn text(s: impl Into<String>) -> Self {
        TemplateSource::Text(s.into())
    }
}

impl Serialize for TemplateSource {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            TemplateSource::Text(s) => serializer.serialize_str(s),
            TemplateSource::Bytes(b) => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("hex", &hex::encode(b))?;
                map.end()
            }
            TemplateSource::Parts(p) => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("parts", p)?;
                map.end()
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TemplateMapForm {
    #[serde(default)]
    hex: Option<String>,
    #[serde(default)]
    base64: Option<String>,
    #[serde(default)]
    parts: Option<Vec<TemplateSource>>,
}

struct TemplateVisitor;

impl<'de> Visitor<'de> for TemplateVisitor {
    type Value = TemplateSource;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a template string, or a map with `hex`, `base64` or `parts`")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<TemplateSource, E> {
        Ok(TemplateSource::Text(v.to_owned()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<TemplateSource, A::Error> {
        let parts = Vec::<TemplateSource>::deserialize(de::value::SeqAccessDeserializer::new(seq))?;
        Ok(TemplateSource::Parts(parts))
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<TemplateSource, A::Error> {
        let form = TemplateMapForm::deserialize(de::value::MapAccessDeserializer::new(map))?;
        match form {
            TemplateMapForm {
                parts: Some(p),
                hex: None,
                base64: None,
            } => Ok(TemplateSource::Parts(p)),
            TemplateMapForm {
                parts: None,
                hex,
                base64,
            } => decode_encoded(EncodedForm { hex, base64 }).map(TemplateSource::Bytes),
            _ => Err(de::Error::custom(
                "expected exactly one of `hex`, `base64` or `parts`",
            )),
        }
    }
}

impl<'de> Deserialize<'de> for TemplateSource {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(TemplateVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_lit_forms() {
        let v: Vec<ByteLit> =
            serde_yaml_ng::from_str("- GET\n- { hex: \"00ff 0d0a\" }\n- { base64: \"AAE=\" }\n")
                .expect("parse");
        assert_eq!(v[0].0, b"GET");
        assert_eq!(v[1].0, vec![0, 0xff, 13, 10]);
        assert_eq!(v[2].0, vec![0, 1]);
        assert!(serde_yaml_ng::from_str::<ByteLit>("{ hex: zz }").is_err());
        assert!(serde_yaml_ng::from_str::<ByteLit>("{ hex: \"00\", base64: \"AA==\" }").is_err());
    }

    #[test]
    fn template_source_forms() {
        let v: Vec<TemplateSource> = serde_yaml_ng::from_str(
            "- \"a ${b}\"\n- { hex: \"0d0a\" }\n- { parts: [\"x\", { hex: \"00\" }] }\n",
        )
        .expect("parse");
        assert_eq!(v[0], TemplateSource::Text("a ${b}".into()));
        assert_eq!(v[1], TemplateSource::Bytes(vec![13, 10]));
        assert_eq!(
            v[2],
            TemplateSource::Parts(vec![
                TemplateSource::Text("x".into()),
                TemplateSource::Bytes(vec![0])
            ])
        );
    }

    #[test]
    fn byte_lit_roundtrip() {
        let lit = ByteLit(vec![0xff, 0x00, b'a']);
        let s = serde_yaml_ng::to_string(&lit).expect("ser");
        let back: ByteLit = serde_yaml_ng::from_str(&s).expect("de");
        assert_eq!(back, lit);
    }
}
