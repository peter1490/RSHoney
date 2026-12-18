//! Internal macros that keep the vocabulary types uniform.
//!
//! * [`closed_enum!`] — an RSHoney vocabulary: a fixed set of snake_case strings. Unknown values
//!   are rejected at deserialisation, so a malformed event is quarantined rather than guessed.
//! * [`open_enum!`] — an external vocabulary (ECS) that grows over time: known values get a
//!   variant, anything else is kept verbatim in `Other`.
//! * [`section!`] — an ECS-style object: every field optional, omitted when absent, and unknown
//!   keys preserved in `extra` so that a round trip is lossless.

/// Declares a closed string enum with `as_str`, `FromStr`, `Display`, serde and JSON Schema.
macro_rules! closed_enum {
    (
        $(#[doc = $tdoc:literal])*
        pub enum $name:ident {
            $(
                $(#[doc = $doc:literal])*
                $var:ident => $s:literal
            ),+ $(,)?
        }
    ) => {
        $(#[doc = $tdoc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum $name {
            $(
                $(#[doc = $doc])*
                $var,
            )+
        }

        impl $name {
            /// Every value, in declaration order.
            pub const ALL: &'static [$name] = &[$($name::$var),+];

            /// The wire spelling.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $($name::$var => $s,)+
                }
            }
        }

        impl ::std::str::FromStr for $name {
            type Err = $crate::UnknownVariant;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $($s => Ok($name::$var),)+
                    _ => Err($crate::UnknownVariant {
                        type_name: stringify!($name),
                        value: s.chars().take(64).collect(),
                    }),
                }
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl ::serde::Serialize for $name {
            fn serialize<S: ::serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(self.as_str())
            }
        }

        impl<'de> ::serde::Deserialize<'de> for $name {
            fn deserialize<D: ::serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = <::std::borrow::Cow<'de, str> as ::serde::Deserialize>::deserialize(d)?;
                s.parse().map_err(|_| {
                    <D::Error as ::serde::de::Error>::unknown_variant(&s, &[$($s),+])
                })
            }
        }

        impl ::schemars::JsonSchema for $name {
            fn schema_name() -> ::std::borrow::Cow<'static, str> {
                stringify!($name).into()
            }

            fn json_schema(_: &mut ::schemars::SchemaGenerator) -> ::schemars::Schema {
                let variants: Vec<::serde_json::Value> = vec![
                    $(
                        ::serde_json::json!({
                            "const": $s,
                            "description": $crate::macros::doc_text(concat!($($doc, "\n"),*)),
                        }),
                    )+
                ];
                let mut schema = ::schemars::json_schema!({
                    "type": "string",
                    "oneOf": variants,
                });
                let description = $crate::macros::doc_text(concat!($($tdoc, "\n"),*));
                if !description.is_empty() {
                    schema.insert("description".into(), description.into());
                }
                schema
            }
        }
    };
}

/// Declares an open string enum: known values as variants, anything else in `Other`.
macro_rules! open_enum {
    (
        $(#[doc = $tdoc:literal])*
        pub enum $name:ident {
            $(
                $(#[doc = $doc:literal])*
                $var:ident => $s:literal
            ),+ $(,)?
        }
    ) => {
        $(#[doc = $tdoc])*
        #[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum $name {
            $(
                $(#[doc = $doc])*
                $var,
            )+
            /// A value this version does not know, kept verbatim.
            Other(String),
        }

        impl $name {
            /// The values this version knows.
            pub const KNOWN: &'static [&'static str] = &[$($s),+];

            /// The wire spelling.
            pub fn as_str(&self) -> &str {
                match self {
                    $($name::$var => $s,)+
                    $name::Other(s) => s,
                }
            }
        }

        impl From<&str> for $name {
            fn from(s: &str) -> Self {
                match s {
                    $($s => $name::$var,)+
                    other => $name::Other(other.to_owned()),
                }
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl ::serde::Serialize for $name {
            fn serialize<S: ::serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(self.as_str())
            }
        }

        impl<'de> ::serde::Deserialize<'de> for $name {
            fn deserialize<D: ::serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = <::std::borrow::Cow<'de, str> as ::serde::Deserialize>::deserialize(d)?;
                Ok($name::from(s.as_ref()))
            }
        }

        impl ::schemars::JsonSchema for $name {
            fn schema_name() -> ::std::borrow::Cow<'static, str> {
                stringify!($name).into()
            }

            fn json_schema(_: &mut ::schemars::SchemaGenerator) -> ::schemars::Schema {
                let mut schema = ::schemars::json_schema!({
                    "type": "string",
                    "examples": [$($s),+],
                });
                let description = $crate::macros::doc_text(concat!($($tdoc, "\n"),*));
                if !description.is_empty() {
                    schema.insert("description".into(), description.into());
                }
                schema
            }
        }
    };
}

/// Declares an ECS-style object whose fields are all optional and whose unknown keys survive.
macro_rules! section {
    (
        $(#[$smeta:meta])*
        pub struct $name:ident {
            $(
                $(#[$fmeta:meta])*
                $field:ident : $ty:ty
            ),* $(,)?
        }
    ) => {
        $(#[$smeta])*
        #[derive(
            Clone, Debug, Default, PartialEq,
            ::serde::Serialize, ::serde::Deserialize, ::schemars::JsonSchema,
        )]
        pub struct $name {
            $(
                $(#[$fmeta])*
                #[serde(default, skip_serializing_if = "Option::is_none")]
                pub $field: Option<$ty>,
            )*
            /// Keys this version does not know, kept verbatim so a round trip is lossless.
            #[serde(flatten)]
            pub extra: $crate::event::Extra,
        }

        impl $name {
            /// True when no field, known or unknown, is set.
            pub fn is_empty(&self) -> bool {
                $(self.$field.is_none() &&)* self.extra.is_empty()
            }
        }
    };
}

/// Turns concatenated doc-comment lines into schema description text: lines of a paragraph
/// are joined with one space, paragraphs are separated by a blank line.
pub(crate) fn doc_text(raw: &str) -> String {
    let mut paragraphs: Vec<String> = Vec::new();
    let mut current = String::new();
    for line in raw.lines().map(str::trim) {
        if line.is_empty() {
            if !current.is_empty() {
                paragraphs.push(std::mem::take(&mut current));
            }
        } else {
            if !current.is_empty() {
                current.push(' ');
            }
            current.push_str(line);
        }
    }
    if !current.is_empty() {
        paragraphs.push(current);
    }
    paragraphs.join("\n\n")
}

pub(crate) use closed_enum;
pub(crate) use open_enum;
pub(crate) use section;
