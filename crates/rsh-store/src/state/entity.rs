//! Typed entities over the generic row store.

use rsh_core::ids::{Id, IdKind};

use super::table::{Meta, TableSpec};
use super::value::SqlValue;

/// A record kept in one state-store table, identified by a typed rsh-core identifier.
///
/// Implemented by the [`entity!`](crate::state::entity) macro, which also derives the
/// [`TableSpec`] from the field list so the Rust type, the generic repositories and the DDL
/// cannot drift apart.
pub trait Entity: Clone + std::fmt::Debug + Send + Sync + 'static {
    /// Identifier kind.
    type Kind: IdKind;
    /// Table description.
    const TABLE: &'static TableSpec;
    /// Identifier.
    fn id(&self) -> Id<Self::Kind>;
    /// Entity columns, in [`TableSpec::columns`] order.
    fn to_row(&self) -> Vec<SqlValue>;
    /// Rebuilds the record from its columns.
    fn from_row(id: Id<Self::Kind>, row: Vec<SqlValue>) -> Result<Self, String>;
}

/// A record and its metadata (revision for optimistic concurrency, timestamps).
#[derive(Clone, Debug, PartialEq)]
pub struct Versioned<E> {
    /// The record.
    pub record: E,
    /// Its metadata.
    pub meta: Meta,
}

/// Declares an entity: the struct (with an `id` field of the given kind), its [`Entity`]
/// implementation and its table description.
macro_rules! entity {
    (
        $(#[$m:meta])*
        pub struct $name:ident {
            table: $table:literal,
            id: $kind:ty,
            fields: {
                $( $(#[$fm:meta])* $field:ident : $fty:ty ),* $(,)?
            },
            unique: [$( [$($u:literal),+] ),* $(,)?],
            references: [$( ($rc:literal, $rt:literal) ),* $(,)?],
            checks: [$($check:expr),* $(,)?],
            indexes: [$( [$($ix:literal),+] ),* $(,)?],
            $( later_indexes: [$( [$($lx:literal),+] ),* $(,)?], )?
            $( later_columns: [$($lc:literal),* $(,)?], )?
            soft_delete: $sd:literal,
            history: $h:literal $(,)?
        }
    ) => {
        $(#[$m])*
        #[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
        pub struct $name {
            /// Identifier.
            pub id: rsh_core::ids::Id<$kind>,
            $( $(#[$fm])* pub $field: $fty, )*
        }

        impl $crate::state::entity::Entity for $name {
            type Kind = $kind;
            const TABLE: &'static $crate::state::table::TableSpec =
                &$crate::state::table::TableSpec {
                    name: $table,
                    id_prefix: <$kind as rsh_core::ids::IdKind>::PREFIX,
                    columns: &[ $( $crate::state::table::ColumnSpec {
                        name: stringify!($field),
                        ty: <$fty as $crate::state::value::SqlField>::TYPE,
                        nullable: <$fty as $crate::state::value::SqlField>::NULLABLE,
                        allowed: <$fty as $crate::state::value::SqlField>::allowed_values,
                    } ),* ],
                    unique: &[ $( &[$($u),+] ),* ],
                    references: &[ $( ($rc, $rt) ),* ],
                    checks: &[ $($check),* ],
                    indexes: &[ $( &[$($ix),+] ),* ],
                    later_indexes: &[ $( $( &[$($lx),+] ),* )? ],
                    later_columns: &[ $( $($lc),* )? ],
                    soft_delete: $sd,
                    history: $h,
                };

            fn id(&self) -> rsh_core::ids::Id<$kind> {
                self.id
            }

            fn to_row(&self) -> Vec<$crate::state::value::SqlValue> {
                vec![ $( $crate::state::value::SqlField::to_sql(&self.$field) ),* ]
            }

            fn from_row(
                id: rsh_core::ids::Id<$kind>,
                row: Vec<$crate::state::value::SqlValue>,
            ) -> Result<Self, String> {
                #[allow(unused_mut, unused_variables)]
                let mut it = row.into_iter();
                $(
                    let $field = <$fty as $crate::state::value::SqlField>::from_sql(
                        it.next().unwrap_or($crate::state::value::SqlValue::Null),
                    )
                    .map_err(|e| format!("{}.{}: {e}", $table, stringify!($field)))?;
                )*
                Ok(Self { id, $($field),* })
            }
        }
    };
}
pub(crate) use entity;

/// Declares a closed vocabulary stored as checked text.
macro_rules! vocab {
    (
        $(#[$m:meta])*
        pub enum $name:ident {
            $( $(#[$vm:meta])* $var:ident => $text:literal ),+ $(,)?
        }
    ) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum $name {
            $( $(#[$vm])* $var ),+
        }

        impl $name {
            /// Every value.
            pub const ALL: &'static [$name] = &[$($name::$var),+];
            /// Stored text.
            pub const fn as_str(self) -> &'static str {
                match self { $( $name::$var => $text ),+ }
            }
        }

        impl std::str::FromStr for $name {
            type Err = ();
            fn from_str(s: &str) -> Result<Self, ()> {
                match s { $( $text => Ok($name::$var), )+ _ => Err(()) }
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(self.as_str())
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = <std::borrow::Cow<'de, str> as serde::Deserialize>::deserialize(d)?;
                s.parse().map_err(|_| serde::de::Error::custom(format!(
                    "unknown {} {:?}", stringify!($name), s.chars().take(64).collect::<String>()
                )))
            }
        }

        $crate::state::value::vocab_field!($name);
    };
}
pub(crate) use vocab;

/// Declares identifier kinds owned by the state store (the rsh-core kinds cover the rest).
macro_rules! kinds {
    ($($(#[$m:meta])* $name:ident => $prefix:literal),+ $(,)?) => {
        $(
            $(#[$m])*
            #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
            pub enum $name {}
            impl rsh_core::ids::IdKind for $name {
                const PREFIX: &'static str = $prefix;
                const NAME: &'static str = stringify!($name);
            }
        )+
    };
}
pub(crate) use kinds;
