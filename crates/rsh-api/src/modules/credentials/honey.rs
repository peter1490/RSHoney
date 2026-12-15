//! Honey credentials: where each was planted, where it was used (docs/05 §2.6).
//!
//! The registry and the matching are credential intelligence's (`rsh_credintel::HoneyRegistry`
//! and its `honey_credential_used` / `honey_credential_partial` findings); [`HoneyCredentialStore`]
//! is the seam. Honeytokens of kind `credential` are registered here when they are created.

use std::net::IpAddr;
use std::sync::LazyLock;

use rsh_base::BoxFuture;
use rsh_core::{DecoyId, HoneytokenId, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::rows::MemoryRows;
use crate::list::{FieldSet, ListQuery, PageOut};
use crate::macros::api_enum;
use crate::store::StoreError;

api_enum! {
    /// What matched when a honey credential was used (`rsh_credintel::HoneyMatchKind`).
    pub enum HoneyMatchKind {
        /// User name and secret.
        Full => "full",
        /// User name only.
        NameOnly => "name_only",
        /// Secret only, with another user name.
        SecretOnly => "secret_only",
    }
}

/// A planted credential and its uses. Never carries the secret.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct HoneyCredential {
    /// Identifier (shared with the honeytoken it came from, when it did).
    pub id: String,
    /// User name as planted.
    pub username: String,
    /// Domain as planted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Where it was planted (decoy, share, file, configuration key…).
    pub planted_at: String,
    /// When.
    pub planted_on: Timestamp,
    /// Decoy it was planted on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy_id: Option<DecoyId>,
    /// Planting campaign.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub campaign: Option<String>,
    /// Honeytoken it belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub honeytoken_id: Option<HoneytokenId>,
    /// Uses with name and secret.
    #[serde(default)]
    pub uses: u64,
    /// Uses with only one of them.
    #[serde(default)]
    pub partial_uses: u64,
    /// Last use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<Timestamp>,
    /// Sources of the uses (at most 32).
    #[serde(default)]
    pub used_from: Vec<IpAddr>,
    /// Where it was used: decoys or production systems (at most 32).
    #[serde(default)]
    pub used_on: Vec<String>,
}

/// One use of a honey credential.
#[derive(Clone, Debug, PartialEq)]
pub struct HoneyUse {
    /// What matched.
    pub kind: HoneyMatchKind,
    /// When.
    pub at: Timestamp,
    /// Source.
    pub source_ip: Option<IpAddr>,
    /// Decoy or system.
    pub system: Option<String>,
}

/// Filterable fields of honey credentials.
pub fn honey_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Identifier.")
            .keyword("username", "/username", "User name.")
            .sortable()
            .keyword("domain", "/domain", "Domain.")
            .text("planted_at", "/planted_at", "Where it was planted.")
            .date("planted_on", "/planted_on", "When it was planted.")
            .sortable()
            .time()
            .keyword("decoy", "/decoy_id", "Decoy it was planted on.")
            .keyword("campaign", "/campaign", "Campaign.")
            .keyword("honeytoken", "/honeytoken_id", "Honeytoken.")
            .number("uses", "/uses", "Full uses.")
            .sortable()
            .number("partial_uses", "/partial_uses", "Partial uses.")
            .sortable()
            .date("last_used_at", "/last_used_at", "Last use.")
            .sortable()
            .ip("used_from", "/used_from", "Source of a use.")
            .keyword("used_on", "/used_on", "Where it was used.")
            .free_text("/username")
            .free_text("/planted_at")
            .build()
    });
    &SET
}

/// The honey-credential registry.
pub trait HoneyCredentialStore: Send + Sync + 'static {
    /// Credentials matching `query` (fields of [`honey_fields`]).
    fn search<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<HoneyCredential>, StoreError>>;
    /// Registers a planted credential. `secret` is the clear secret, which the implementation
    /// hashes under its own key and drops (`rsh_credintel::HoneyRegistry::register`); it is
    /// never stored or returned.
    fn register<'a>(
        &'a self,
        credential: HoneyCredential,
        secret: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StoreError>>;
}

/// In-memory [`HoneyCredentialStore`], bounded. Keeps no secret.
pub struct MemoryHoneyCredentials {
    rows: MemoryRows<HoneyCredential>,
}

impl Default for MemoryHoneyCredentials {
    fn default() -> Self {
        Self::new(100_000)
    }
}

impl MemoryHoneyCredentials {
    /// A registry holding at most `capacity` credentials.
    pub fn new(capacity: usize) -> Self {
        Self {
            rows: MemoryRows::new(capacity),
        }
    }

    /// Records a use (credential intelligence's job in production). False when unknown.
    pub fn record_use(&self, id: &str, u: HoneyUse) -> Result<bool, StoreError> {
        self.rows.update(id, |c| {
            match u.kind {
                HoneyMatchKind::Full => c.uses = c.uses.saturating_add(1),
                _ => c.partial_uses = c.partial_uses.saturating_add(1),
            }
            if c.last_used_at.is_none_or(|l| l < u.at) {
                c.last_used_at = Some(u.at);
            }
            if let Some(ip) = u.source_ip
                && !c.used_from.contains(&ip)
                && c.used_from.len() < 32
            {
                c.used_from.push(ip);
            }
            if let Some(s) = &u.system
                && !c.used_on.contains(s)
                && c.used_on.len() < 32
            {
                c.used_on.push(s.clone());
            }
        })
    }

    /// Number of credentials.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

impl HoneyCredentialStore for MemoryHoneyCredentials {
    fn search<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<HoneyCredential>, StoreError>> {
        Box::pin(async move { Ok(self.rows.search(query)) })
    }

    fn register<'a>(
        &'a self,
        credential: HoneyCredential,
        _secret: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            if self.rows.get(&credential.id).is_some() {
                return Err(StoreError::AlreadyExists);
            }
            let key = credential.id.clone();
            self.rows.upsert(&key, credential)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cred(id: &str) -> HoneyCredential {
        HoneyCredential {
            id: id.into(),
            username: "svc-backup".into(),
            domain: Some("corp".into()),
            planted_at: "share".into(),
            planted_on: Timestamp::from_unix_seconds(1_767_225_600).unwrap(),
            decoy_id: None,
            campaign: None,
            honeytoken_id: None,
            uses: 0,
            partial_uses: 0,
            last_used_at: None,
            used_from: vec![],
            used_on: vec![],
        }
    }

    #[tokio::test]
    async fn registry_keeps_no_secret_and_counts_uses() {
        let reg = MemoryHoneyCredentials::new(10);
        reg.register(cred("h1"), b"Planted-Secret-1").await.unwrap();
        assert_eq!(
            reg.register(cred("h1"), b"x").await,
            Err(StoreError::AlreadyExists)
        );
        let at = Timestamp::from_unix_seconds(1_767_226_000).unwrap();
        for kind in [HoneyMatchKind::Full, HoneyMatchKind::Full] {
            let u = HoneyUse {
                kind,
                at,
                source_ip: Some("203.0.113.1".parse().unwrap()),
                system: Some("vpn".into()),
            };
            assert!(reg.record_use("h1", u).unwrap());
        }
        let c = reg.rows.get("h1").unwrap();
        assert_eq!(
            (c.uses, c.used_from.len(), c.last_used_at),
            (2, 1, Some(at))
        );
        assert!(
            !serde_json::to_string(&c)
                .unwrap()
                .contains("Planted-Secret-1")
        );
        let missing = HoneyUse {
            kind: HoneyMatchKind::Full,
            at,
            source_ip: None,
            system: None,
        };
        assert!(!reg.record_use("nope", missing).unwrap());
    }
}
