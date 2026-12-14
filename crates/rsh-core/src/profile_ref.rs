//! `name@version` references to profile versions.

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Why a string is not a profile reference.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProfileRefError {
    /// No `@` between name and version.
    #[error("expected `name@version`")]
    MissingVersion,
    /// Name is empty, too long, or not `[a-z0-9][a-z0-9._-]*`.
    #[error("invalid profile name")]
    BadName,
    /// Version is empty, too long, or not `[A-Za-z0-9][A-Za-z0-9._+-]*`.
    #[error("invalid profile version")]
    BadVersion,
}

/// A profile at a pinned version, written `name@version` (`fortinet-fortigate@7.2.4`).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProfileRef {
    name: String,
    version: String,
}

const MAX_PART: usize = 128;

impl ProfileRef {
    /// Builds and validates a reference.
    pub fn new(name: &str, version: &str) -> Result<Self, ProfileRefError> {
        let name_ok = !name.is_empty()
            && name.len() <= MAX_PART
            && name.bytes().enumerate().all(|(i, b)| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || (i > 0 && matches!(b, b'.' | b'_' | b'-'))
            });
        if !name_ok {
            return Err(ProfileRefError::BadName);
        }
        let version_ok = !version.is_empty()
            && version.len() <= MAX_PART
            && version.bytes().enumerate().all(|(i, b)| {
                b.is_ascii_alphanumeric() || (i > 0 && matches!(b, b'.' | b'_' | b'+' | b'-'))
            });
        if !version_ok {
            return Err(ProfileRefError::BadVersion);
        }
        Ok(Self {
            name: name.to_owned(),
            version: version.to_owned(),
        })
    }

    /// Profile name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Pinned version.
    pub fn version(&self) -> &str {
        &self.version
    }
}

impl FromStr for ProfileRef {
    type Err = ProfileRefError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (name, version) = s.split_once('@').ok_or(ProfileRefError::MissingVersion)?;
        Self::new(name, version)
    }
}

impl fmt::Display for ProfileRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.name, self.version)
    }
}

impl fmt::Debug for ProfileRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl Serialize for ProfileRef {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ProfileRef {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <Cow<'de, str>>::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

impl schemars::JsonSchema for ProfileRef {
    fn schema_name() -> Cow<'static, str> {
        "ProfileRef".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^[a-z0-9][a-z0-9._-]*@[A-Za-z0-9][A-Za-z0-9._+-]*$",
            "description": "Profile at a pinned version, `name@version`.",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_display() {
        let r: ProfileRef = "fortinet-fortigate@7.2.4".parse().unwrap();
        assert_eq!(r.name(), "fortinet-fortigate");
        assert_eq!(r.version(), "7.2.4");
        assert_eq!(r.to_string(), "fortinet-fortigate@7.2.4");
        assert_eq!(
            "fortigate".parse::<ProfileRef>(),
            Err(ProfileRefError::MissingVersion)
        );
        assert_eq!(
            "Forti@1".parse::<ProfileRef>(),
            Err(ProfileRefError::BadName)
        );
        assert_eq!("x@".parse::<ProfileRef>(), Err(ProfileRefError::BadVersion));
        assert_eq!(
            "x@1@2".parse::<ProfileRef>(),
            Err(ProfileRefError::BadVersion)
        );
    }
}
