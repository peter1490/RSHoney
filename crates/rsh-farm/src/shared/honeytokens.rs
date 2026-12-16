//! Honeytoken values for the profile runtime and their `rshoney.honeytoken` events.
//!
//! A value is either configured (`honeytokens.values`) or derived:
//! `hex(SHA-256(key ‖ "rsh-farm/honeytoken/v1" ‖ decoy ‖ profile ‖ pack ‖ token ‖ kind))`,
//! each field length-prefixed, truncated to the configured number of digits. Events carry
//! a keyed hash of the value, never the value.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use rsh_base::Env;
use rsh_core::event::{HoneytokenAction, HoneytokenDetail, HoneytokenKind};
use rsh_profile::{HoneytokenRequest, HoneytokenSource};
use sha2::{Digest, Sha256};

use crate::config::HoneytokensSection;
use crate::error::FarmError;

/// File name of the generated key inside `node.state_dir`.
pub const KEY_FILE: &str = "honeytoken.key";

/// Which token: where it is planted and what it is.
#[derive(Clone, Copy, Debug)]
pub struct TokenRef<'a> {
    /// Decoy id.
    pub decoy: &'a str,
    /// Profile bundle id.
    pub profile: &'a str,
    /// Declaring pack (`None` for profile-level tokens).
    pub pack: Option<&'a str>,
    /// Token id within the pack or profile.
    pub token: &'a str,
    /// Declared kind.
    pub kind: &'a str,
}

/// Resolves the tokens vuln packs and profiles plant.
#[derive(Clone)]
pub struct NodeHoneytokens {
    key: Option<[u8; 32]>,
    fixed: Arc<BTreeMap<String, String>>,
    digits: usize,
}

impl std::fmt::Debug for NodeHoneytokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeHoneytokens")
            .field("derived", &self.key.is_some())
            .field("fixed", &self.fixed.len())
            .finish()
    }
}

/// Writes a new file readable by its owner only.
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), FarmError> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| FarmError::io(path, e))?;
    f.write_all(bytes).map_err(|e| FarmError::io(path, e))
}

fn put(h: &mut Sha256, field: &[u8]) {
    h.update((field.len() as u64).to_be_bytes());
    h.update(field);
}

impl NodeHoneytokens {
    /// A source with an explicit key (`None`: fixed values only).
    pub fn new(section: &HoneytokensSection, key: Option<[u8; 32]>) -> Self {
        Self {
            key,
            fixed: Arc::new(section.values.clone()),
            digits: section.derived_hex_digits.clamp(8, 64),
        }
    }

    /// Loads or creates the key as `section` and `state_dir` direct.
    pub fn load(
        section: &HoneytokensSection,
        state_dir: Option<&Path>,
        env: &dyn Env,
    ) -> Result<Self, FarmError> {
        let key = match (&section.key_file, state_dir) {
            (Some(path), _) => Some(crate::node::read_key(path, "honeytoken key")?),
            (None, Some(dir)) => {
                let path = dir.join(KEY_FILE);
                if path.exists() {
                    Some(crate::node::read_key(&path, "honeytoken key")?)
                } else {
                    let mut key = [0u8; 32];
                    env.fill_random(&mut key);
                    std::fs::create_dir_all(dir).map_err(|e| FarmError::io(dir, e))?;
                    write_private(&path, hex::encode(key).as_bytes())?;
                    Some(key)
                }
            }
            (None, None) => None,
        };
        Ok(Self::new(section, key))
    }

    /// The value planted for a token, if any.
    pub fn value(&self, t: &TokenRef<'_>) -> Option<String> {
        if let Some(p) = t.pack
            && let Some(v) = self.fixed.get(&format!("{p}/{}", t.token))
        {
            return Some(v.clone());
        }
        if let Some(v) = self.fixed.get(t.token) {
            return Some(v.clone());
        }
        let key = self.key.as_ref()?;
        let mut h = Sha256::new();
        h.update(key);
        put(&mut h, b"rsh-farm/honeytoken/v1");
        for f in [t.decoy, t.profile, t.pack.unwrap_or(""), t.token, t.kind] {
            put(&mut h, f.as_bytes());
        }
        let mut out = hex::encode(h.finalize());
        out.truncate(self.digits);
        Some(out)
    }

    /// Keyed hash of a value, for events.
    pub fn value_hash(&self, value: &str) -> String {
        let mut h = Sha256::new();
        h.update(self.key.unwrap_or_default());
        put(&mut h, b"rsh-farm/honeytoken-hash/v1");
        put(&mut h, value.as_bytes());
        hex::encode(h.finalize())
    }

    /// The `rshoney.honeytoken` detail for a token emitted to a session.
    pub fn emitted(&self, t: &TokenRef<'_>, session: &str, planted_in: &str) -> HoneytokenDetail {
        let mut d = HoneytokenDetail {
            action: Some(HoneytokenAction::Emitted),
            kind: event_kind(t.kind),
            value_hash: self.value(t).map(|v| self.value_hash(&v)),
            planted_decoy: Some(t.decoy.to_owned()),
            planted_session: Some(session.to_owned()),
            planted_in: Some(planted_in.to_owned()),
            ..HoneytokenDetail::default()
        };
        d.extra
            .insert("token".into(), serde_json::Value::from(t.token));
        d.extra
            .insert("declared_kind".into(), serde_json::Value::from(t.kind));
        if let Some(p) = t.pack {
            d.extra.insert("pack".into(), serde_json::Value::from(p));
        }
        d
    }
}

/// The event kind for a profile's declared kind, when it names one of rsh-core's.
fn event_kind(kind: &str) -> Option<HoneytokenKind> {
    serde_json::from_value(serde_json::Value::from(kind)).ok()
}

impl HoneytokenSource for NodeHoneytokens {
    fn resolve(&self, r: &HoneytokenRequest<'_>) -> Option<String> {
        self.value(&TokenRef {
            decoy: r.decoy,
            profile: r.profile,
            pack: r.pack,
            token: r.token,
            kind: r.kind,
        })
    }
}

/// Where a honeytoken handed out by a service lives (a directory account, a key-value entry), for `rshoney.honeytoken` events.
#[derive(Clone, Debug)]
pub struct TokenPlace {
    /// Decoy id.
    pub decoy: String,
    /// Profile bundle id (`name@version`).
    pub profile: String,
}

impl TokenPlace {
    /// The `emitted` (handed to a source) or `tripped` (used) event detail of `token`, with
    /// the platform's keyed hash of the token identity (never a secret value): the same token
    /// always gives the same hash, so the pipeline ties an emission to a later trip.
    pub fn detail(
        &self,
        ctx: &NodeHoneytokens,
        token: &str,
        session: &str,
        planted_in: &str,
        tripped: bool,
    ) -> HoneytokenDetail {
        let r = TokenRef {
            decoy: &self.decoy,
            profile: &self.profile,
            pack: None,
            token,
            kind: "credential",
        };
        let mut d = ctx.emitted(&r, session, &crate::shared::text::capped(planted_in));
        if tripped {
            d.action = Some(HoneytokenAction::Tripped);
            d.observed_on = Some("decoy".into());
            d.observed_system = Some(self.decoy.clone());
            d.trip_source = Some("decoy".into());
        }
        d
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section() -> HoneytokensSection {
        let mut s = HoneytokensSection::default();
        s.values.insert("pk/fixed".into(), "F1".into());
        s.values.insert("bare".into(), "B1".into());
        s
    }

    fn r<'a>(decoy: &'a str, pack: Option<&'a str>, token: &'a str, kind: &'a str) -> TokenRef<'a> {
        TokenRef {
            decoy,
            profile: "p",
            pack,
            token,
            kind,
        }
    }

    #[test]
    fn fixed_values_win_and_derived_values_are_stable_per_decoy() {
        let t = NodeHoneytokens::new(&section(), Some([7; 32]));
        assert_eq!(
            t.value(&r("d", Some("pk"), "fixed", "k")).as_deref(),
            Some("F1")
        );
        assert_eq!(
            t.value(&r("d", Some("other"), "bare", "k")).as_deref(),
            Some("B1")
        );
        let a = t.value(&r("d1", Some("pk"), "tok", "api_key"));
        assert_eq!(a, t.value(&r("d1", Some("pk"), "tok", "api_key")));
        assert_ne!(a, t.value(&r("d2", Some("pk"), "tok", "api_key")));
        assert_eq!(a.map(|v| v.len()), Some(32));
        let no_key = NodeHoneytokens::new(&section(), None);
        assert_eq!(no_key.value(&r("d", None, "tok", "k")), None);
    }

    #[test]
    fn events_hash_the_value() {
        let t = NodeHoneytokens::new(&section(), Some([1; 32]));
        let d = t.emitted(&r("dcy", Some("pk"), "fixed", "api_key"), "ses", "route");
        assert_eq!(d.kind, Some(HoneytokenKind::ApiKey));
        let h = d.value_hash.unwrap_or_default();
        assert_eq!(h.len(), 64);
        assert!(!h.contains("F1"));
        assert_eq!(
            t.emitted(&r("dcy", Some("pk"), "fixed", "hash"), "s", "r")
                .kind,
            None
        );
    }
}
