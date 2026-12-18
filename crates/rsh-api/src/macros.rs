//! Internal macros.
//!
//! [`api_enum!`] declares a closed string vocabulary of the API (roles, statuses, scopes…): the
//! wire spelling is explicit, unknown values are rejected at deserialisation, and the JSON
//! Schema lists every value with its description.

/// Declares a closed string enum with `as_str`, `ALL`, `FromStr`, `Display`, serde and JSON
/// Schema.
///
/// Extra derives go in one `#[derive(..)]` after the enum's doc comment; with
/// `#[derive(Default)]`, mark the default variant `#[default]` after its doc comment.
macro_rules! api_enum {
    (
        $(#[doc = $tdoc:literal])*
        $(#[derive($($derive:ident),+ $(,)?)])?
        pub enum $name:ident {
            $(
                $(#[doc = $doc:literal])*
                // `$dflt` is never written: it only carries the optional marker to the output.
                $(#[default $($dflt:tt)?])?
                $var:ident => $s:literal
            ),+ $(,)?
        }
    ) => {
        $(#[doc = $tdoc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        $(#[derive($($derive),+)])?
        pub enum $name {
            $(
                $(#[doc = $doc])*
                $(#[default $($dflt)?])?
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

            /// One-line description of the value.
            pub fn describe(self) -> &'static str {
                match self {
                    $($name::$var => $crate::macros::first_line(concat!($($doc, "\n",)* "")),)+
                }
            }
        }

        impl ::std::str::FromStr for $name {
            type Err = $crate::macros::UnknownValue;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $($s => Ok($name::$var),)+
                    _ => Err($crate::macros::UnknownValue {
                        type_name: stringify!($name),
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
                let values: Vec<&'static str> = vec![$($s),+];
                let lines: Vec<String> = vec![
                    $(format!("* `{}`: {}", $s, $crate::macros::first_line(concat!($($doc, "\n",)* ""))),)+
                ];
                let head = $crate::macros::doc_text(concat!($($tdoc, "\n",)* ""));
                let description = if head.is_empty() {
                    lines.join("\n")
                } else {
                    format!("{head}\n\n{}", lines.join("\n"))
                };
                ::schemars::json_schema!({
                    "type": "string",
                    "enum": values,
                    "description": description,
                })
            }
        }
    };
}

pub(crate) use api_enum;

/// A string that is not one of a closed vocabulary's values.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("not a valid {type_name}")]
pub struct UnknownValue {
    /// Name of the vocabulary.
    pub type_name: &'static str,
}

/// Joins doc-comment lines into one trimmed paragraph text.
pub fn doc_text(raw: &str) -> String {
    raw.lines()
        .map(str::trim)
        .collect::<Vec<_>>()
        .join(" ")
        .trim()
        .to_owned()
}

/// First non-empty line of a doc comment, trimmed.
pub fn first_line(raw: &'static str) -> &'static str {
    raw.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
}
