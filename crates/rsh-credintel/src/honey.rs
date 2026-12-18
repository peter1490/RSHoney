//! Honey credentials: planted credentials whose use tells the analyst where the attacker
//! has been.
//!
//! The registry keeps, per planted credential, the user name, a keyed hash of the secret
//! (one per pepper in use; never the clear secret), the planting place, time and campaign.
//! An attempt that matches a registered pair is a [`HoneyHit::Full`]; the right name with
//! a wrong or missing secret is a [`HoneyHit::NameOnly`]; a registered secret with another
//! name is a [`HoneyHit::SecretOnly`].

use std::collections::{BTreeMap, HashMap};

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

use crate::keys::{KeyError, KeyProvider, KeyedHash, secret_hash_with};
use crate::names::{self, NormalizedName};
use crate::observation::{CredentialRecord, SecretKind};
use crate::secret::SecretBytes;
use crate::timestamp::Timestamp;

/// A registered honey credential (no clear secret).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoneyCredential {
    /// Identifier (shared with the honeytoken service).
    pub id: String,
    /// User name as planted.
    pub username: String,
    /// Domain as planted, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Keyed hashes of the secret, one per pepper.
    pub secret_hashes: Vec<KeyedHash>,
    /// Where it was planted (decoy, share, file, configuration key…).
    pub planted_at: String,
    /// When it was planted.
    pub planted_on: Timestamp,
    /// Planting campaign.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub campaign: Option<String>,
}

/// Registration input carrying the clear secret, which is hashed and then dropped
/// (zeroised).
#[derive(Debug)]
pub struct HoneyCredentialSpec {
    /// Identifier.
    pub id: String,
    /// User name.
    pub username: String,
    /// Domain.
    pub domain: Option<String>,
    /// Clear secret.
    pub secret: SecretBytes,
    /// Planting place.
    pub planted_at: String,
    /// Planting time.
    pub planted_on: Timestamp,
    /// Campaign.
    pub campaign: Option<String>,
}

/// Registration failure.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HoneyError {
    /// Keys unavailable.
    #[error(transparent)]
    Key(#[from] KeyError),
    /// Identifier already registered.
    #[error("honey credential `{0}` is already registered")]
    Duplicate(String),
    /// User name empty after normalisation.
    #[error("honey credential `{0}` has an empty or non-matchable user name")]
    BadName(String),
    /// The registry is full.
    #[error("honey credential registry is full")]
    Full,
}

/// Which part of a honey credential matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoneyMatchKind {
    /// User name and secret.
    Full,
    /// User name only (secret wrong or absent).
    NameOnly,
    /// Secret only, with another user name.
    SecretOnly,
}

/// A match of an attempt against a honey credential.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoneyHit {
    /// What matched.
    pub kind: HoneyMatchKind,
    /// Honey credential identifier.
    pub honey_id: String,
    /// Where it was planted.
    pub planted_at: String,
    /// When it was planted.
    pub planted_on: Timestamp,
    /// Campaign.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub campaign: Option<String>,
    /// Whether the attempt carried a comparable secret (clear-text password).
    pub secret_presented: bool,
}

/// One user-name form to watch for in production logs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchEntry {
    /// The user name as it would appear in a log.
    pub username: String,
    /// Form: `bare`, `down_level` or `principal_name`.
    pub form: String,
    /// Honey credential identifier.
    pub honey_id: String,
    /// Campaign.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub campaign: Option<String>,
    /// Planting place.
    pub planted_at: String,
}

#[derive(Default)]
struct Inner {
    by_id: BTreeMap<String, (HoneyCredential, String)>,
    by_local: HashMap<String, Vec<String>>,
    by_secret: HashMap<KeyedHash, Vec<String>>,
}

/// Registry of planted credentials.
pub struct HoneyRegistry {
    inner: RwLock<Inner>,
    max_entries: usize,
}

impl std::fmt::Debug for HoneyRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HoneyRegistry")
            .field("entries", &self.len())
            .finish()
    }
}

impl Default for HoneyRegistry {
    fn default() -> Self {
        Self::new(100_000)
    }
}

impl HoneyRegistry {
    /// An empty registry holding at most `max_entries` credentials.
    pub fn new(max_entries: usize) -> Self {
        Self {
            inner: RwLock::new(Inner::default()),
            max_entries,
        }
    }

    /// Number of registered credentials.
    pub fn len(&self) -> usize {
        self.inner.read().by_id.len()
    }

    /// Whether the registry is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Registers a credential from its clear secret: one keyed hash is computed per pepper
    /// the provider lists, then the clear secret is dropped. After a pepper rotation,
    /// register again (the honeytoken service holds the clear values).
    pub fn register(
        &self,
        spec: HoneyCredentialSpec,
        keys: &dyn KeyProvider,
    ) -> Result<(), HoneyError> {
        let mut hashes = Vec::new();
        for id in keys.pepper_ids() {
            hashes.push(secret_hash_with(keys, &id, spec.secret.expose())?);
        }
        self.register_hashed(HoneyCredential {
            id: spec.id,
            username: spec.username,
            domain: spec.domain,
            secret_hashes: hashes,
            planted_at: spec.planted_at,
            planted_on: spec.planted_on,
            campaign: spec.campaign,
        })
    }

    /// Registers a credential whose keyed hashes were computed elsewhere.
    pub fn register_hashed(&self, cred: HoneyCredential) -> Result<(), HoneyError> {
        let n = names::normalize(
            cred.username.as_bytes(),
            cred.domain.as_deref().map(str::as_bytes),
        );
        if !n.is_matchable() {
            return Err(HoneyError::BadName(cred.id));
        }
        let mut g = self.inner.write();
        if g.by_id.contains_key(&cred.id) {
            return Err(HoneyError::Duplicate(cred.id));
        }
        if g.by_id.len() >= self.max_entries {
            return Err(HoneyError::Full);
        }
        g.by_local
            .entry(n.local.clone())
            .or_default()
            .push(cred.id.clone());
        for h in &cred.secret_hashes {
            g.by_secret
                .entry(h.clone())
                .or_default()
                .push(cred.id.clone());
        }
        g.by_id.insert(cred.id.clone(), (cred, n.local));
        Ok(())
    }

    /// Removes a credential. Returns whether it was registered.
    pub fn remove(&self, id: &str) -> bool {
        let mut g = self.inner.write();
        let Some((cred, local)) = g.by_id.remove(id) else {
            return false;
        };
        if let Some(v) = g.by_local.get_mut(&local) {
            v.retain(|x| x != id);
            if v.is_empty() {
                g.by_local.remove(&local);
            }
        }
        for h in &cred.secret_hashes {
            if let Some(v) = g.by_secret.get_mut(h) {
                v.retain(|x| x != id);
                if v.is_empty() {
                    g.by_secret.remove(h);
                }
            }
        }
        true
    }

    /// Matches one record (with its normalised user name) against the registry.
    pub fn check(&self, record: &CredentialRecord, name: Option<&NormalizedName>) -> Vec<HoneyHit> {
        let g = self.inner.read();
        if g.by_id.is_empty() {
            return Vec::new();
        }
        let comparable = record.secret.kind == SecretKind::Plaintext;
        let name_ids: &[String] = name
            .filter(|n| n.is_matchable())
            .and_then(|n| g.by_local.get(&n.local))
            .map_or(&[], Vec::as_slice);
        // The record's own hash, then its hashes under the other peppers of a rotation in
        // progress (a credential registered before the switch has no hash under the new one).
        let mut secret_ids: Vec<String> = Vec::new();
        if comparable {
            let hashes = record.secret.secret_hash.iter().chain(
                record
                    .alt_hashes
                    .iter()
                    .filter_map(|a| a.secret_hash.as_ref()),
            );
            for h in hashes {
                for id in g.by_secret.get(h).map_or(&[][..], Vec::as_slice) {
                    if !secret_ids.contains(id) {
                        secret_ids.push(id.clone());
                    }
                }
            }
        }
        let secret_ids = secret_ids.as_slice();
        let hit = |id: &String, kind: HoneyMatchKind| {
            g.by_id.get(id).map(|(c, _)| HoneyHit {
                kind,
                honey_id: c.id.clone(),
                planted_at: c.planted_at.clone(),
                planted_on: c.planted_on,
                campaign: c.campaign.clone(),
                secret_presented: comparable,
            })
        };
        let mut out = Vec::new();
        for id in name_ids {
            let kind = if secret_ids.contains(id) {
                HoneyMatchKind::Full
            } else {
                HoneyMatchKind::NameOnly
            };
            out.extend(hit(id, kind));
        }
        for id in secret_ids {
            if !name_ids.contains(id) {
                out.extend(hit(id, HoneyMatchKind::SecretOnly));
            }
        }
        out
    }

    /// The user-name watch list: every form of every registered name, with the given
    /// down-level domains and principal-name suffixes added to bare names.
    pub fn watchlist(&self, netbios_domains: &[String], suffixes: &[String]) -> Vec<WatchEntry> {
        let g = self.inner.read();
        let mut out = Vec::new();
        for (c, local) in g.by_id.values() {
            let entry = |username: String, form: &str| WatchEntry {
                username,
                form: form.to_owned(),
                honey_id: c.id.clone(),
                campaign: c.campaign.clone(),
                planted_at: c.planted_at.clone(),
            };
            out.push(entry(local.clone(), "bare"));
            let mut domains: Vec<String> = netbios_domains.to_vec();
            let mut sfx: Vec<String> = suffixes.to_vec();
            if let Some(d) = &c.domain {
                if d.contains('.') {
                    sfx.push(d.clone());
                } else {
                    domains.push(d.clone());
                }
            }
            domains.sort_unstable_by_key(|d| d.to_uppercase());
            domains.dedup_by_key(|d| d.to_uppercase());
            sfx.sort_unstable_by_key(|d| d.to_lowercase());
            sfx.dedup_by_key(|d| d.to_lowercase());
            for d in domains {
                out.push(entry(
                    format!("{}\\{}", d.to_uppercase(), local),
                    "down_level",
                ));
            }
            for s in sfx {
                out.push(entry(
                    format!("{}@{}", local, s.to_lowercase()),
                    "principal_name",
                ));
            }
        }
        out
    }

    /// The watch list as CSV (`username,form,honey_id,campaign,planted_at`), the lookup-table
    /// format SIEM searches import. Fields are quoted when needed, and values starting with
    /// a spreadsheet formula character are prefixed with `'`.
    pub fn watchlist_csv(&self, netbios_domains: &[String], suffixes: &[String]) -> String {
        let mut out = String::from("username,form,honey_id,campaign,planted_at\n");
        for e in self.watchlist(netbios_domains, suffixes) {
            let fields = [
                e.username.as_str(),
                e.form.as_str(),
                e.honey_id.as_str(),
                e.campaign.as_deref().unwrap_or(""),
                e.planted_at.as_str(),
            ];
            let line: Vec<String> = fields.iter().map(|f| csv_field(f)).collect();
            out.push_str(&line.join(","));
            out.push('\n');
        }
        out
    }
}

/// Quotes a CSV field when needed and neutralises spreadsheet formulas.
pub(crate) fn csv_field(f: &str) -> String {
    let mut v = String::with_capacity(f.len().saturating_add(3));
    if f.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        v.push('\'');
    }
    v.push_str(f);
    if v.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", v.replace('"', "\"\""))
    } else {
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_quoting() {
        assert_eq!(csv_field("plain"), "plain");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_field("=cmd()"), "'=cmd()");
    }
}
