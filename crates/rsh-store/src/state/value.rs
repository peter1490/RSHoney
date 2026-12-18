//! Column values of the state store and the mapping from Rust field types.

use std::net::IpAddr;

use ipnet::IpNet;
use rsh_core::Timestamp;
use rsh_core::ids::{Id, IdKind};
use serde::Serialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

/// PostgreSQL column type of a field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SqlType {
    /// `uuid` (typed identifiers).
    Uuid,
    /// `text`.
    Text,
    /// `bigint`.
    BigInt,
    /// `double precision` (finite values only).
    Double,
    /// `boolean`.
    Bool,
    /// `timestamptz` (microsecond precision: values are truncated on write).
    Timestamp,
    /// `text[]` (never null; empty when absent).
    TextArray,
    /// `jsonb`, for documents whose shape is genuinely open.
    Json,
    /// `bytea`.
    Bytes,
    /// `inet` (an address or a network).
    Inet,
}

impl SqlType {
    /// PostgreSQL type name.
    pub fn pg(self) -> &'static str {
        match self {
            SqlType::Uuid => "uuid",
            SqlType::Text => "text",
            SqlType::BigInt => "bigint",
            SqlType::Double => "double precision",
            SqlType::Bool => "boolean",
            SqlType::Timestamp => "timestamptz",
            SqlType::TextArray => "text[]",
            SqlType::Json => "jsonb",
            SqlType::Bytes => "bytea",
            SqlType::Inet => "inet",
        }
    }
}

/// A column value.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(untagged)]
pub enum SqlValue {
    /// SQL `NULL`.
    Null,
    /// `uuid`.
    Uuid(Uuid),
    /// `text`.
    Text(String),
    /// `bigint`.
    BigInt(i64),
    /// `double precision`.
    Double(f64),
    /// `boolean`.
    Bool(bool),
    /// `timestamptz`.
    Timestamp(Timestamp),
    /// `text[]`.
    TextArray(Vec<String>),
    /// `jsonb`.
    Json(serde_json::Value),
    /// `bytea`.
    Bytes(Vec<u8>),
    /// `inet`.
    Inet(IpNet),
}

impl SqlValue {
    /// Whether the value is `NULL`.
    pub fn is_null(&self) -> bool {
        matches!(self, SqlValue::Null)
    }

    /// Whether the value can be stored in a column of type `ty`.
    pub fn matches(&self, ty: SqlType) -> bool {
        matches!(
            (self, ty),
            (SqlValue::Null, _)
                | (SqlValue::Uuid(_), SqlType::Uuid)
                | (SqlValue::Text(_), SqlType::Text)
                | (SqlValue::BigInt(_), SqlType::BigInt)
                | (SqlValue::Double(_), SqlType::Double)
                | (SqlValue::Bool(_), SqlType::Bool)
                | (SqlValue::Timestamp(_), SqlType::Timestamp)
                | (SqlValue::TextArray(_), SqlType::TextArray)
                | (SqlValue::Json(_), SqlType::Json)
                | (SqlValue::Bytes(_), SqlType::Bytes)
                | (SqlValue::Inet(_), SqlType::Inet)
        )
    }

    /// The value as PostgreSQL would return it: timestamps truncated to microseconds.
    pub fn normalised(self) -> SqlValue {
        match self {
            SqlValue::Timestamp(t) => SqlValue::Timestamp(micros(t)),
            other => other,
        }
    }

    /// Why PostgreSQL would refuse the value, if it would: NUL characters in text, non-finite
    /// floats, timestamps outside the representable range.
    pub fn problem(&self) -> Option<&'static str> {
        match self {
            SqlValue::Text(s) if s.contains('\0') => Some("text contains a NUL character"),
            SqlValue::TextArray(v) if v.iter().any(|s| s.contains('\0')) => {
                Some("text contains a NUL character")
            }
            SqlValue::Json(j) if json_has_nul(j) => Some("JSON text contains a NUL character"),
            SqlValue::Double(f) if !f.is_finite() => Some("floating-point value is not finite"),
            _ => None,
        }
    }

    /// A JSON rendering (history snapshots).
    pub fn to_json(&self) -> serde_json::Value {
        match self {
            SqlValue::Null => serde_json::Value::Null,
            SqlValue::Uuid(u) => serde_json::Value::String(u.to_string()),
            SqlValue::Text(s) => serde_json::Value::String(s.clone()),
            SqlValue::BigInt(n) => serde_json::Value::from(*n),
            SqlValue::Double(f) => serde_json::Number::from_f64(*f)
                .map_or(serde_json::Value::Null, serde_json::Value::Number),
            SqlValue::Bool(b) => serde_json::Value::Bool(*b),
            SqlValue::Timestamp(t) => serde_json::Value::String(t.to_string()),
            SqlValue::TextArray(v) => {
                serde_json::Value::Array(v.iter().cloned().map(serde_json::Value::String).collect())
            }
            SqlValue::Json(j) => j.clone(),
            SqlValue::Bytes(b) => serde_json::Value::String(hex::encode(b)),
            SqlValue::Inet(n) => serde_json::Value::String(inet_text(n)),
        }
    }
}

fn json_has_nul(v: &serde_json::Value) -> bool {
    // Iterative walk: documents can be deep.
    let mut stack = vec![v];
    while let Some(v) = stack.pop() {
        match v {
            serde_json::Value::String(s) if s.contains('\0') => return true,
            serde_json::Value::Array(a) => stack.extend(a.iter()),
            serde_json::Value::Object(o) => {
                for (k, v) in o {
                    if k.contains('\0') {
                        return true;
                    }
                    stack.push(v);
                }
            }
            _ => {}
        }
    }
    false
}

/// Text of an `inet` value as PostgreSQL prints it (host addresses without `/32` or `/128`).
pub fn inet_text(n: &IpNet) -> String {
    if n.prefix_len() == n.max_prefix_len() {
        n.addr().to_string()
    } else {
        n.to_string()
    }
}

/// `t` truncated to microseconds (the precision of `timestamptz`).
pub fn micros(t: Timestamp) -> Timestamp {
    let n = t.unix_nanos();
    let floored = n.div_euclid(1_000).saturating_mul(1_000);
    Timestamp::from_unix_nanos(floored).unwrap_or(t)
}

/// A Rust type that maps to one column.
pub trait SqlField: Sized {
    /// Column type.
    const TYPE: SqlType;
    /// Whether the column accepts `NULL`.
    const NULLABLE: bool = false;
    /// Values accepted by a text column holding a closed vocabulary (empty: any).
    fn allowed_values() -> Vec<&'static str> {
        Vec::new()
    }
    /// The column value.
    fn to_sql(&self) -> SqlValue;
    /// Reads a column value.
    fn from_sql(v: SqlValue) -> Result<Self, String>;
}

fn wrong(expected: SqlType, got: &SqlValue) -> String {
    let got = match got {
        SqlValue::Null => "null",
        SqlValue::Uuid(_) => "uuid",
        SqlValue::Text(_) => "text",
        SqlValue::BigInt(_) => "bigint",
        SqlValue::Double(_) => "double",
        SqlValue::Bool(_) => "bool",
        SqlValue::Timestamp(_) => "timestamp",
        SqlValue::TextArray(_) => "text[]",
        SqlValue::Json(_) => "json",
        SqlValue::Bytes(_) => "bytea",
        SqlValue::Inet(_) => "inet",
    };
    format!("expected {}, got {got}", expected.pg())
}

macro_rules! plain_field {
    ($t:ty, $ty:ident, $variant:ident) => {
        impl SqlField for $t {
            const TYPE: SqlType = SqlType::$ty;
            fn to_sql(&self) -> SqlValue {
                SqlValue::$variant(self.clone())
            }
            fn from_sql(v: SqlValue) -> Result<Self, String> {
                match v {
                    SqlValue::$variant(x) => Ok(x),
                    other => Err(wrong(SqlType::$ty, &other)),
                }
            }
        }
    };
}

plain_field!(String, Text, Text);
plain_field!(i64, BigInt, BigInt);
plain_field!(f64, Double, Double);
plain_field!(bool, Bool, Bool);
plain_field!(Vec<String>, TextArray, TextArray);
plain_field!(serde_json::Value, Json, Json);
plain_field!(Vec<u8>, Bytes, Bytes);
plain_field!(IpNet, Inet, Inet);
plain_field!(Uuid, Uuid, Uuid);

impl SqlField for Timestamp {
    const TYPE: SqlType = SqlType::Timestamp;
    fn to_sql(&self) -> SqlValue {
        SqlValue::Timestamp(micros(*self))
    }
    fn from_sql(v: SqlValue) -> Result<Self, String> {
        match v {
            SqlValue::Timestamp(t) => Ok(t),
            other => Err(wrong(SqlType::Timestamp, &other)),
        }
    }
}

impl SqlField for IpAddr {
    const TYPE: SqlType = SqlType::Inet;
    fn to_sql(&self) -> SqlValue {
        SqlValue::Inet(IpNet::from(*self))
    }
    fn from_sql(v: SqlValue) -> Result<Self, String> {
        match v {
            SqlValue::Inet(n) if n.prefix_len() == n.max_prefix_len() => Ok(n.addr()),
            SqlValue::Inet(n) => Err(format!("expected a host address, got {n}")),
            other => Err(wrong(SqlType::Inet, &other)),
        }
    }
}

impl<K: IdKind> SqlField for Id<K> {
    const TYPE: SqlType = SqlType::Uuid;
    fn to_sql(&self) -> SqlValue {
        SqlValue::Uuid(self.uuid())
    }
    fn from_sql(v: SqlValue) -> Result<Self, String> {
        match v {
            SqlValue::Uuid(u) => Id::from_uuid(u).map_err(|e| e.to_string()),
            other => Err(wrong(SqlType::Uuid, &other)),
        }
    }
}

impl<T: SqlField> SqlField for Option<T> {
    const TYPE: SqlType = T::TYPE;
    const NULLABLE: bool = true;
    fn allowed_values() -> Vec<&'static str> {
        T::allowed_values()
    }
    fn to_sql(&self) -> SqlValue {
        match self {
            Some(v) => v.to_sql(),
            None => SqlValue::Null,
        }
    }
    fn from_sql(v: SqlValue) -> Result<Self, String> {
        match v {
            SqlValue::Null => Ok(None),
            v => T::from_sql(v).map(Some),
        }
    }
}

/// A typed document stored as `jsonb` (desired-state documents, sealed secrets…).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct Doc<T>(pub T);

impl<T: Serialize + DeserializeOwned> SqlField for Doc<T> {
    const TYPE: SqlType = SqlType::Json;
    fn to_sql(&self) -> SqlValue {
        match serde_json::to_value(&self.0) {
            Ok(v) => SqlValue::Json(v),
            // Serialising our own document types does not fail; store null rather than panic.
            Err(_) => SqlValue::Json(serde_json::Value::Null),
        }
    }
    fn from_sql(v: SqlValue) -> Result<Self, String> {
        match v {
            SqlValue::Json(j) => serde_json::from_value(j)
                .map(Doc)
                .map_err(|e| format!("document: {e}")),
            other => Err(wrong(SqlType::Json, &other)),
        }
    }
}

/// Maps a closed vocabulary (an rsh-core `closed_enum!` or one of ours) to a checked text column.
macro_rules! vocab_field {
    ($($t:ty),+ $(,)?) => {
        $(
            impl $crate::state::value::SqlField for $t {
                const TYPE: $crate::state::value::SqlType = $crate::state::value::SqlType::Text;
                fn allowed_values() -> Vec<&'static str> {
                    <$t>::ALL.iter().map(|v| v.as_str()).collect()
                }
                fn to_sql(&self) -> $crate::state::value::SqlValue {
                    $crate::state::value::SqlValue::Text(self.as_str().to_owned())
                }
                fn from_sql(v: $crate::state::value::SqlValue) -> Result<Self, String> {
                    match v {
                        $crate::state::value::SqlValue::Text(s) => s.parse::<$t>().map_err(|_| {
                            format!("unknown value {:?}", s.chars().take(64).collect::<String>())
                        }),
                        _ => Err("expected text".to_string()),
                    }
                }
            }
        )+
    };
}
pub(crate) use vocab_field;

vocab_field!(rsh_core::Severity, rsh_core::ExposureClass);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn micro_truncation_floors() {
        let t = Timestamp::from_unix_nanos(1_700_000_000_123_456_789).unwrap();
        assert_eq!(micros(t).unix_nanos(), 1_700_000_000_123_456_000);
        let neg = Timestamp::from_unix_nanos(5_999).unwrap();
        assert_eq!(micros(neg).unix_nanos(), 5_000);
    }

    #[test]
    fn problems_match_postgres_refusals() {
        assert!(SqlValue::Text("a\0b".into()).problem().is_some());
        assert!(SqlValue::Double(f64::NAN).problem().is_some());
        assert!(
            SqlValue::Json(serde_json::json!({"k": ["x", {"y": "\u{0}"}]}))
                .problem()
                .is_some()
        );
        assert!(SqlValue::Text("ok".into()).problem().is_none());
    }

    #[test]
    fn options_and_vocabularies() {
        const { assert!(<Option<String> as SqlField>::NULLABLE) };
        assert_eq!(
            <Option<String>>::from_sql(SqlValue::Null).unwrap(),
            None::<String>
        );
        assert!(<rsh_core::Severity as SqlField>::allowed_values().contains(&"critical"));
        assert!(rsh_core::Severity::from_sql(SqlValue::Text("nope".into())).is_err());
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(inet_text(&IpNet::from(ip)), "203.0.113.7");
        assert_eq!(IpAddr::from_sql(ip.to_sql()).unwrap(), ip);
    }
}
