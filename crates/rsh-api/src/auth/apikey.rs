//! API keys for automation: shown once at creation, stored as a SHA-256 hash, scoped to roles,
//! always expiring, with last-used tracking.
//!
//! Token format: `rshk_<26 characters of the key id>_<43 characters of secret>`. The id part
//! locates the record; the secret is compared in constant time against the stored hash.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use rsh_core::{Sha256Digest, Timestamp};
use serde::{Deserialize, Serialize};

use crate::auth::secret::{API_KEY_PREFIX, digest_eq, hash_secret, split_token};
use crate::authz::Role;
use crate::ids::ApiKeyId;
use crate::store::{Repository, StoreError};

/// A stored API key (the secret itself is never stored).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiKeyRecord {
    /// Identifier.
    pub id: ApiKeyId,
    /// Human name.
    pub name: String,
    /// What the key is for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Roles the key holds.
    pub roles: BTreeSet<Role>,
    /// Principal that created it (and owns it).
    pub owner: String,
    /// SHA-256 of the secret.
    pub secret_sha256: Sha256Digest,
    /// Creation time.
    pub created_at: Timestamp,
    /// Expiry (mandatory).
    pub expires_at: Timestamp,
    /// Last use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<Timestamp>,
    /// Source address of the last use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_from: Option<String>,
    /// Revocation time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<Timestamp>,
    /// Who revoked it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_by: Option<String>,
}

impl ApiKeyRecord {
    /// True when not revoked and not expired at `now`.
    pub fn usable(&self, now: Timestamp) -> bool {
        self.revoked_at.is_none() && now < self.expires_at
    }
}

/// Why a key was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyFailure {
    /// Unknown, wrong secret, revoked.
    Invalid,
    /// Expired.
    Expired,
    /// Store unavailable.
    Unavailable,
}

/// Validates API keys and records their use.
#[derive(Clone)]
pub struct ApiKeys {
    repo: Arc<dyn Repository<ApiKeyRecord>>,
    touch_interval: Duration,
}

impl ApiKeys {
    /// Keys stored in `repo`; `last_used_at` is written at most every `touch_interval`.
    pub fn new(repo: Arc<dyn Repository<ApiKeyRecord>>, touch_interval: Duration) -> Self {
        Self {
            repo,
            touch_interval,
        }
    }

    /// The repository.
    pub fn repo(&self) -> &Arc<dyn Repository<ApiKeyRecord>> {
        &self.repo
    }

    /// Validates `token`, records the use, returns the record.
    pub async fn authenticate(
        &self,
        token: &str,
        now: Timestamp,
        from: Option<&str>,
    ) -> Result<ApiKeyRecord, KeyFailure> {
        let (suffix, secret) = split_token(API_KEY_PREFIX, token).ok_or(KeyFailure::Invalid)?;
        let id: ApiKeyId = format!("key_{suffix}")
            .parse()
            .map_err(|_| KeyFailure::Invalid)?;
        let stored = match self.repo.get(&id.to_string()).await {
            Ok(Some(v)) => v,
            Ok(None) => return Err(KeyFailure::Invalid),
            Err(_) => return Err(KeyFailure::Unavailable),
        };
        if !digest_eq(&stored.value.secret_sha256, &hash_secret(secret)) {
            return Err(KeyFailure::Invalid);
        }
        if stored.value.revoked_at.is_some() {
            return Err(KeyFailure::Invalid);
        }
        if now >= stored.value.expires_at {
            return Err(KeyFailure::Expired);
        }
        let due = stored
            .value
            .last_used_at
            .and_then(|t| now.duration_since(t))
            .is_none_or(|d| d >= self.touch_interval);
        if due {
            let mut next = stored.value.clone();
            next.last_used_at = Some(now);
            next.last_used_from = from.map(|f| crate::error::clip(f, 64));
            match self
                .repo
                .update(&id.to_string(), stored.revision, next)
                .await
            {
                Ok(_) | Err(StoreError::Conflict { .. }) => {}
                Err(e) => tracing::warn!(error = %e, "api key last-use update failed"),
            }
        }
        Ok(stored.value)
    }
}
